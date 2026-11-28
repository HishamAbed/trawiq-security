
from collections import Counter, deque
from pathlib import Path

from scapy.all import PcapReader, IP, IPv6, TCP

from detection.rules import (
    TCP_SYN_WINDOW_SECONDS,
    TCP_SYN_THRESHOLD,
    TCP_INCOMPLETE_RATIO_THRESHOLD,
)


# =====================================================
# TRAWIQ SECURITY - TCP ANALYZER
# Flow + Session Tracking + SYN Flood Detection
# =====================================================

# Backward-compatible aliases; canonical values are in detection/rules.py.
SYN_WINDOW_SECONDS = TCP_SYN_WINDOW_SECONDS
SYN_THRESHOLD = TCP_SYN_THRESHOLD
INCOMPLETE_RATIO_THRESHOLD = TCP_INCOMPLETE_RATIO_THRESHOLD


# =====================================================
# ENDPOINTS
# =====================================================

def get_endpoint(packet, source=True):
    tcp = packet[TCP]

    if IP in packet:
        ip = packet[IP]
    elif IPv6 in packet:
        ip = packet[IPv6]
    else:
        return None

    if source:
        return ip.src, int(tcp.sport)

    return ip.dst, int(tcp.dport)


def get_flow_key(src, dst):
    return tuple(sorted([src, dst]))


# =====================================================
# FLOW AND SESSION CREATION
# =====================================================

def create_tcp_flow(src, dst, timestamp):
    return {
        "src": src,
        "dst": dst,
        "first_seen": timestamp,
        "last_seen": timestamp,
        "packets": 0,
        "bytes": 0,
        "syn": 0,
        "syn_ack": 0,
        "ack": 0,
        "fin": 0,
        "rst": 0,
        "syn_sources": set(),
        "fin_sources": set(),
        "initiator": None,
        "responder": None,
        "client_isn": None,
        "server_isn": None,
        "expected_client_ack": None,
        "expected_server_ack": None,
        "handshake_state": "NOT_STARTED",
        "handshake_completed": False,
        "flags": Counter(),
        "options": Counter(),
        "mss_values": Counter(),
        "window_scales": Counter(),
        "window_sizes": Counter(),
    }


def create_tcp_session(src, dst, seq, timestamp):
    return {
        "initiator": src,
        "responder": dst,
        "client_isn": seq,
        "server_isn": None,
        "expected_client_ack": (seq + 1) % (2 ** 32),
        "expected_server_ack": None,
        "first_seen": timestamp,
        "last_seen": timestamp,
        "state": "SYN_SENT",
        "handshake_completed": False,
    }


# =====================================================
# TCP FLAGS
# =====================================================

def get_flag_names(flags):
    flag_map = [
        (0x01, "FIN"),
        (0x02, "SYN"),
        (0x04, "RST"),
        (0x08, "PSH"),
        (0x10, "ACK"),
        (0x20, "URG"),
        (0x40, "ECE"),
        (0x80, "CWR"),
        (0x100, "NS"),
    ]

    names = [
        name for bit, name in flag_map
        if flags & bit
    ]

    return " + ".join(names) if names else "NO FLAGS"


def get_flag_anomalies(flags):
    anomalies = []

    if flags == 0:
        anomalies.append("NULL_SCAN")

    if flags & 0x02 and flags & 0x01:
        anomalies.append("SYN_FIN")

    if flags & 0x02 and flags & 0x04:
        anomalies.append("SYN_RST")

    if flags & 0x01 and flags & 0x04:
        anomalies.append("FIN_RST")

    if flags & 0x29 == 0x29:
        anomalies.append("XMAS_SCAN")

    return anomalies


# =====================================================
# SESSION-AWARE HANDSHAKE TRACKING
# =====================================================

def update_handshake(flow, sessions, session_id,
                     src, dst, tcp, flags, timestamp):

    syn = bool(flags & 0x02)
    ack = bool(flags & 0x10)
    rst = bool(flags & 0x04)

    seq = int(tcp.seq)
    ack_number = int(tcp.ack)

    flow["last_seen"] = max(flow["last_seen"], timestamp)

    if rst:
        return

    # ---------------------------------------------
    # Initial SYN: create an independent session
    # ---------------------------------------------

    if syn and not ack:

        flow["syn"] += 1
        flow["syn_sources"].add(src)

        if session_id not in sessions:
            sessions[session_id] = create_tcp_session(
                src, dst, seq, timestamp
            )

        session = sessions[session_id]
        session["last_seen"] = timestamp

        flow["initiator"] = src
        flow["responder"] = dst
        flow["client_isn"] = seq
        flow["expected_client_ack"] = session["expected_client_ack"]
        flow["handshake_state"] = session["state"]

        return

    # ---------------------------------------------
    # Server SYN-ACK
    # ---------------------------------------------

    if syn and ack:

        flow["syn_ack"] += 1

        candidates = [
            session for session in sessions.values()
            if session["initiator"] == dst
            and session["responder"] == src
            and session["expected_client_ack"] == ack_number
            and session["state"] in ("SYN_SENT", "SYN_ACK_RECEIVED")
        ]

        if candidates:
            session = max(
                candidates,
                key=lambda item: item["first_seen"]
            )

            session["server_isn"] = seq
            session["expected_server_ack"] = (
                seq + 1
            ) % (2 ** 32)

            session["state"] = "SYN_ACK_RECEIVED"
            session["last_seen"] = timestamp

            flow["server_isn"] = seq
            flow["expected_server_ack"] = session["expected_server_ack"]
            flow["handshake_state"] = session["state"]

        return

    # ---------------------------------------------
    # Final ACK
    # ---------------------------------------------

    if ack and not syn:

        flow["ack"] += 1

        candidates = [
            session for session in sessions.values()
            if session["initiator"] == src
            and session["responder"] == dst
            and session["expected_server_ack"] == ack_number
            and session["state"] == "SYN_ACK_RECEIVED"
        ]

        if candidates:
            session = max(
                candidates,
                key=lambda item: item["first_seen"]
            )

            session["state"] = "ESTABLISHED"
            session["handshake_completed"] = True
            session["last_seen"] = timestamp

            flow["handshake_state"] = "ESTABLISHED"
            flow["handshake_completed"] = True


# =====================================================
# SYN FLOOD DETECTION
# =====================================================

def detect_syn_flood(
    syn_events,
    flows,
    sessions=None,
    window_seconds=SYN_WINDOW_SECONDS,
    syn_threshold=SYN_THRESHOLD,
    incomplete_ratio_threshold=INCOMPLETE_RATIO_THRESHOLD,
):

    events = sorted(
        syn_events,
        key=lambda event: event["timestamp"]
    )

    active_window = deque()
    destination_events = {}

    alerts = []
    emitted_alerts = set()

    for event in events:

        timestamp = event["timestamp"]
        destination = event["destination"]
        cutoff = timestamp - window_seconds

        while (
            active_window
            and active_window[0]["timestamp"] < cutoff
        ):
            expired = active_window.popleft()
            expired_destination = expired["destination"]

            destination_events[expired_destination].popleft()

        active_window.append(event)

        if destination not in destination_events:
            destination_events[destination] = deque()

        destination_events[destination].append(event)

        current_events = destination_events[destination]
        syn_count = len(current_events)

        if syn_count < syn_threshold:
            continue

        incomplete = 0

        for attempt in current_events:

            if sessions is not None and "session_id" in attempt:
                session = sessions.get(attempt["session_id"])
                completed = (
                    session is not None
                    and session["handshake_completed"]
                )
            else:
                flow = flows.get(attempt["flow_key"])
                completed = (
                    flow is not None
                    and flow["handshake_completed"]
                )

            if not completed:
                incomplete += 1

        total = syn_count
        ratio = incomplete / total if total else 0

        if ratio < incomplete_ratio_threshold:
            continue

        alert_window = int(timestamp // window_seconds)
        alert_key = (destination, alert_window)

        if alert_key in emitted_alerts:
            continue

        emitted_alerts.add(alert_key)

        alerts.append({
            "type": "SYN_FLOOD",
            "destination": destination,
            "syn_count": syn_count,
            "incomplete_connections": incomplete,
            "total_connections": total,
            "incomplete_ratio": round(ratio, 2),
            "severity": "HIGH",
            "timestamp": timestamp,
            "window": alert_window,
        })

    return alerts


# =====================================================
# PCAP ANALYSIS
# =====================================================

def analyze_pcap(pcap_path):

    pcap_path = Path(pcap_path)

    if not pcap_path.exists():
        raise FileNotFoundError(
            f"PCAP file not found: {pcap_path}"
        )

    flows = {}
    sessions = {}
    syn_events = []
    seen_syn_attempts = set()
    alerts = []

    total_packets = 0

    flag_distribution = Counter()
    anomaly_distribution = Counter()

    with PcapReader(str(pcap_path)) as packets:

        for packet in packets:

            if TCP not in packet:
                continue

            src = get_endpoint(packet, True)
            dst = get_endpoint(packet, False)

            if src is None or dst is None:
                continue

            tcp = packet[TCP]
            timestamp = float(packet.time)
            flags = int(tcp.flags)

            total_packets += 1

            flow_key = get_flow_key(src, dst)

            if flow_key not in flows:
                flows[flow_key] = create_tcp_flow(
                    src, dst, timestamp
                )

            flow = flows[flow_key]

            flow["packets"] += 1
            flow["bytes"] += len(packet)

            flow["first_seen"] = min(
                flow["first_seen"], timestamp
            )

            flow["last_seen"] = max(
                flow["last_seen"], timestamp
            )

            flag_name = get_flag_names(flags)

            flow["flags"][flag_name] += 1
            flag_distribution[flag_name] += 1

            is_syn = bool(flags & 0x02)
            is_ack = bool(flags & 0x10)

            session_id = None

            if is_syn and not is_ack:

                session_id = (
                    flow_key,
                    src,
                    dst,
                    int(tcp.seq)
                )

            update_handshake(
                flow,
                sessions,
                session_id,
                src,
                dst,
                tcp,
                flags,
                timestamp
            )

            # Record each distinct initial SYN attempt once
            if is_syn and not is_ack:

                attempt_id = (
                    flow_key,
                    src,
                    dst,
                    int(tcp.seq)
                )

                if attempt_id not in seen_syn_attempts:

                    seen_syn_attempts.add(attempt_id)

                    syn_events.append({
                        "timestamp": timestamp,
                        "source": src[0],
                        "source_port": src[1],
                        "destination": dst[0],
                        "destination_port": dst[1],
                        "sequence": int(tcp.seq),
                        "flow_key": flow_key,
                        "session_id": attempt_id,
                    })

            if flags & 0x01:
                flow["fin"] += 1
                flow["fin_sources"].add(src)

            if flags & 0x04:
                flow["rst"] += 1

            for option_name, option_value in tcp.options:

                flow["options"][option_name] += 1

                if option_name == "MSS":
                    flow["mss_values"][option_value] += 1

                elif option_name == "WScale":
                    flow["window_scales"][option_value] += 1

            flow["window_sizes"][tcp.window] += 1

            for anomaly in get_flag_anomalies(flags):

                anomaly_distribution[anomaly] += 1

                alerts.append({
                    "type": anomaly,
                    "source": src,
                    "destination": dst,
                    "timestamp": timestamp,
                    "severity": "LOW",
                })

    # ---------------------------------------------
    # Session statistics
    # ---------------------------------------------

    completed = sum(
        1 for session in sessions.values()
        if session["handshake_completed"]
    )

    incomplete = sum(
        1 for session in sessions.values()
        if not session["handshake_completed"]
    )

    handshake_states = Counter(
        flow["handshake_state"]
        for flow in flows.values()
    )

    reset_connections = sum(
        1 for flow in flows.values()
        if flow["rst"] > 0
    )

    both_fin = sum(
        1 for flow in flows.values()
        if len(flow["fin_sources"]) >= 2
    )

    # ---------------------------------------------
    # SYN Flood detection
    # ---------------------------------------------

    syn_flood_alerts = detect_syn_flood(
        syn_events,
        flows,
        sessions=sessions
    )

    alerts.extend(syn_flood_alerts)

    return {
        "total_packets": total_packets,
        "total_flows": len(flows),
        "total_sessions": len(sessions),
        "total_syn_attempts": len(syn_events),
        "completed_handshakes": completed,
        "incomplete_handshakes": incomplete,
        "reset_connections": reset_connections,
        "both_fin_connections": both_fin,
        "handshake_states": handshake_states,
        "flag_distribution": flag_distribution,
        "anomaly_distribution": anomaly_distribution,
        "syn_flood_alerts": syn_flood_alerts,
        "alerts": alerts,
        "flows": flows,
        "sessions": sessions,
        "syn_events": syn_events,
    }


# =====================================================
# REPORT
# =====================================================

def print_report(results):

    print("=" * 65)
    print("TRAWIQ SECURITY - TCP ANALYSIS REPORT")
    print("=" * 65)

    print(f"\nTCP Packets: {results['total_packets']}")
    print(f"TCP Flows: {results['total_flows']}")
    print(f"TCP Sessions: {results['total_sessions']}")
    print(f"Unique SYN Attempts: {results['total_syn_attempts']}")

    print("\nHandshake Statistics:")
    print(f"Completed: {results['completed_handshakes']}")
    print(f"Incomplete: {results['incomplete_handshakes']}")

    print("\nHandshake States:")

    for state, count in results["handshake_states"].items():
        print(f"{state}: {count}")

    print("\nConnection Termination:")
    print(f"Connections with RST: {results['reset_connections']}")
    print(
        "Connections with FIN from both sides: "
        f"{results['both_fin_connections']}"
    )

    print("\nTCP Flags Distribution:")

    for flag, count in results["flag_distribution"].most_common():
        print(f"{flag}: {count}")

    print("\nPotential Flag Anomalies:")

    if not results["anomaly_distribution"]:
        print("No unusual flag combinations detected.")

    for name, count in results["anomaly_distribution"].items():
        print(f"{name}: {count}")

    print("\nSYN Flood Detection:")

    if not results["syn_flood_alerts"]:
        print("No potential SYN Flood detected.")

    for alert in results["syn_flood_alerts"]:
        print(
            f"ALERT: {alert['type']} | "
            f"Destination: {alert['destination']} | "
            f"SYN Attempts: {alert['syn_count']} | "
            f"Incomplete: {alert['incomplete_connections']} | "
            f"Ratio: {alert['incomplete_ratio']} | "
            f"Severity: {alert['severity']}"
        )

    print("\nTotal Alerts:", len(results["alerts"]))
    print("\nTCP Analysis Completed.")


# =====================================================
# MAIN
# =====================================================

if __name__ == "__main__":

    pcap_file = "data/processed/live_capture.pcap"

    results = analyze_pcap(pcap_file)

    print_report(results)
