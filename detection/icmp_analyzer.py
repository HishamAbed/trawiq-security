"""ICMPv4 and ICMPv6 traffic analysis and basic abuse detection."""

from collections import Counter, defaultdict

from scapy.all import PcapReader, ICMP

from detection._utils import ensure_pcap_exists, get_ip_pair, peak_event_count, peak_unique_count
from detection.rules import (
    ICMP_ECHO_WINDOW_SECONDS,
    ICMP_ECHO_FLOOD_THRESHOLD,
    ICMP_SWEEP_WINDOW_SECONDS,
    ICMP_SWEEP_DESTINATION_THRESHOLD,
    RULE_DESCRIPTIONS,
)


def _get_icmpv6_type(packet):
    """Find the first ICMPv6 layer, including extension-header packets."""
    try:
        for layer_class in packet.layers():
            if layer_class.__name__.startswith("ICMPv6"):
                layer = packet.getlayer(layer_class)
                if layer is not None and hasattr(layer, "type"):
                    return int(layer.type)
    except (AttributeError, TypeError, ValueError):
        return None
    return None


def analyze_pcap(
    pcap_path,
    echo_window_seconds=ICMP_ECHO_WINDOW_SECONDS,
    echo_flood_threshold=ICMP_ECHO_FLOOD_THRESHOLD,
    sweep_window_seconds=ICMP_SWEEP_WINDOW_SECONDS,
    sweep_destination_threshold=ICMP_SWEEP_DESTINATION_THRESHOLD,
):
    """Count ICMP messages and detect echo floods and ping sweeps."""
    path = ensure_pcap_exists(pcap_path)
    total_packets = 0
    icmpv4_packets = 0
    icmpv6_packets = 0
    type_counts = Counter()
    echo_events = defaultdict(list)
    sweep_events = defaultdict(list)
    neighbor_discovery = Counter()

    with PcapReader(str(path)) as packets:
        for packet in packets:
            src_ip, dst_ip = get_ip_pair(packet)
            if src_ip is None or dst_ip is None:
                continue

            protocol = None
            message_type = None
            if ICMP in packet:
                protocol = "ICMP"
                message_type = int(packet[ICMP].type)
                icmpv4_packets += 1
            else:
                message_type = _get_icmpv6_type(packet)
                if message_type is not None:
                    protocol = "ICMPv6"
                    icmpv6_packets += 1

            if protocol is None:
                continue

            timestamp = float(packet.time)
            total_packets += 1
            type_counts[(protocol, message_type)] += 1

            # IPv4 Echo Request = 8; IPv6 Echo Request = 128.
            is_echo_request = (
                (protocol == "ICMP" and message_type == 8)
                or (protocol == "ICMPv6" and message_type == 128)
            )

            if is_echo_request:
                echo_events[(protocol, src_ip, dst_ip)].append(timestamp)
                sweep_events[src_ip].append((timestamp, dst_ip))

            # ICMPv6 Neighbor Discovery is counted, not treated as an attack.
            if protocol == "ICMPv6" and message_type in {133, 134, 135, 136, 137}:
                neighbor_discovery[message_type] += 1

    alerts = []

    for (protocol, src_ip, dst_ip), timestamps in echo_events.items():
        peak, peak_time = peak_event_count(timestamps, echo_window_seconds)
        if peak >= echo_flood_threshold:
            alerts.append({
                "type": "ICMP_ECHO_FLOOD",
                "protocol": protocol,
                "severity": "MEDIUM",
                "source": src_ip,
                "destination": dst_ip,
                "timestamp": peak_time,
                "description": RULE_DESCRIPTIONS["ICMP_ECHO_FLOOD"],
                "evidence": {
                    "echo_requests_in_window": peak,
                    "window_seconds": echo_window_seconds,
                    "threshold": echo_flood_threshold,
                },
            })

    for src_ip, events in sweep_events.items():
        peak, peak_time = peak_unique_count(events, sweep_window_seconds)
        if peak >= sweep_destination_threshold:
            alerts.append({
                "type": "ICMP_PING_SWEEP",
                "protocol": "ICMP/ICMPv6",
                "severity": "MEDIUM",
                "source": src_ip,
                "destination": None,
                "timestamp": peak_time,
                "description": RULE_DESCRIPTIONS["ICMP_PING_SWEEP"],
                "evidence": {
                    "unique_destinations": peak,
                    "window_seconds": sweep_window_seconds,
                    "threshold": sweep_destination_threshold,
                },
            })

    readable_types = {
        f"{protocol}:{message_type}": count
        for (protocol, message_type), count in sorted(type_counts.items())
    }
    readable_nd = {str(kind): count for kind, count in sorted(neighbor_discovery.items())}

    return {
        "protocol": "ICMP/ICMPv6",
        "total_packets": total_packets,
        "icmpv4_packets": icmpv4_packets,
        "icmpv6_packets": icmpv6_packets,
        "message_type_counts": readable_types,
        "neighbor_discovery_counts": readable_nd,
        "alerts": alerts,
    }


if __name__ == "__main__":
    results = analyze_pcap("data/processed/live_capture.pcap")
    print("TRAWIQ SECURITY - ICMP ANALYSIS")
    print("ICMPv4 packets:", results["icmpv4_packets"])
    print("ICMPv6 packets:", results["icmpv6_packets"])
    print("Neighbor Discovery:", results["neighbor_discovery_counts"])
    print("Alerts:", len(results["alerts"]))
    for alert in results["alerts"]:
        print(alert)
