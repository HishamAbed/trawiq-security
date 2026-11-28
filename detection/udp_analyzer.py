"""UDP traffic analysis and rule-based UDP threat detection."""

from collections import Counter, defaultdict, deque

from scapy.all import PcapReader, UDP

from detection._utils import ensure_pcap_exists, get_ip_pair, peak_event_count, peak_unique_count
from detection.rules import (
    UDP_FLOOD_WINDOW_SECONDS,
    UDP_FLOOD_PACKET_THRESHOLD,
    UDP_DISTRIBUTED_FLOOD_PACKET_THRESHOLD,
    UDP_PORT_SCAN_WINDOW_SECONDS,
    UDP_PORT_SCAN_PORT_THRESHOLD,
    RULE_DESCRIPTIONS,
)


def analyze_pcap(
    pcap_path,
    flood_window_seconds=UDP_FLOOD_WINDOW_SECONDS,
    flood_threshold=UDP_FLOOD_PACKET_THRESHOLD,
    distributed_flood_threshold=UDP_DISTRIBUTED_FLOOD_PACKET_THRESHOLD,
    port_scan_window_seconds=UDP_PORT_SCAN_WINDOW_SECONDS,
    port_scan_threshold=UDP_PORT_SCAN_PORT_THRESHOLD,
):
    """Analyze UDP packets, packet rates, destination ports, and anomalies."""
    path = ensure_pcap_exists(pcap_path)
    packet_count = 0
    total_bytes = 0
    source_counts = Counter()
    destination_counts = Counter()
    destination_port_counts = Counter()
    source_destination_events = defaultdict(list)
    destination_events = defaultdict(list)
    scan_events = defaultdict(list)
    flow_keys = set()

    with PcapReader(str(path)) as packets:
        for packet in packets:
            if UDP not in packet:
                continue
            src_ip, dst_ip = get_ip_pair(packet)
            if src_ip is None or dst_ip is None:
                continue

            udp = packet[UDP]
            src_port = int(udp.sport)
            dst_port = int(udp.dport)
            timestamp = float(packet.time)
            packet_len = len(packet)

            packet_count += 1
            total_bytes += packet_len
            source_counts[src_ip] += 1
            destination_counts[dst_ip] += 1
            destination_port_counts[dst_port] += 1

            source_destination_events[(src_ip, dst_ip)].append(timestamp)
            destination_events[dst_ip].append((timestamp, src_ip))
            scan_events[(src_ip, dst_ip)].append((timestamp, dst_port))
            flow_keys.add((src_ip, src_port, dst_ip, dst_port))

    alerts = []

    # Single-source UDP flood detection.
    for (src_ip, dst_ip), timestamps in source_destination_events.items():
        peak, peak_time = peak_event_count(timestamps, flood_window_seconds)
        if peak >= flood_threshold:
            alerts.append({
                "type": "UDP_FLOOD",
                "protocol": "UDP",
                "severity": "HIGH",
                "source": src_ip,
                "destination": dst_ip,
                "timestamp": peak_time,
                "description": RULE_DESCRIPTIONS["UDP_FLOOD"],
                "evidence": {
                    "packets_in_window": peak,
                    "window_seconds": flood_window_seconds,
                    "threshold": flood_threshold,
                },
            })

    # Aggregate rate can reveal a distributed flood from multiple sources.
    for dst_ip, events in destination_events.items():
        active = deque()
        active_sources = Counter()
        peak = 0
        peak_source_count = 0
        peak_time = None
        for timestamp, src_ip in sorted(events):
            cutoff = timestamp - flood_window_seconds
            while active and active[0][0] < cutoff:
                _, old_source = active.popleft()
                active_sources[old_source] -= 1
                if active_sources[old_source] == 0:
                    del active_sources[old_source]
            active.append((timestamp, src_ip))
            active_sources[src_ip] += 1
            if len(active) > peak:
                peak = len(active)
                peak_source_count = len(active_sources)
                peak_time = timestamp
        if peak >= distributed_flood_threshold and peak_source_count >= 2:
            alerts.append({
                "type": "UDP_DISTRIBUTED_FLOOD",
                "protocol": "UDP",
                "severity": "HIGH",
                "source": None,
                "destination": dst_ip,
                "timestamp": peak_time,
                "description": RULE_DESCRIPTIONS["UDP_DISTRIBUTED_FLOOD"],
                "evidence": {
                    "packets_in_window": peak,
                    "unique_sources": peak_source_count,
                    "window_seconds": flood_window_seconds,
                    "threshold": distributed_flood_threshold,
                },
            })

    # UDP port scan: many distinct destination ports on one target.
    for (src_ip, dst_ip), events in scan_events.items():
        peak, peak_time = peak_unique_count(events, port_scan_window_seconds)
        if peak >= port_scan_threshold:
            alerts.append({
                "type": "UDP_PORT_SCAN",
                "protocol": "UDP",
                "severity": "MEDIUM",
                "source": src_ip,
                "destination": dst_ip,
                "timestamp": peak_time,
                "description": RULE_DESCRIPTIONS["UDP_PORT_SCAN"],
                "evidence": {
                    "unique_destination_ports": peak,
                    "window_seconds": port_scan_window_seconds,
                    "threshold": port_scan_threshold,
                },
            })

    return {
        "protocol": "UDP",
        "total_packets": packet_count,
        "total_bytes": total_bytes,
        "total_flows": len(flow_keys),
        "top_sources": source_counts.most_common(10),
        "top_destinations": destination_counts.most_common(10),
        "top_destination_ports": destination_port_counts.most_common(10),
        "alerts": alerts,
    }


if __name__ == "__main__":
    results = analyze_pcap("data/processed/live_capture.pcap")
    print("TRAWIQ SECURITY - UDP ANALYSIS")
    print("UDP packets:", results["total_packets"])
    print("UDP flows:", results["total_flows"])
    print("Alerts:", len(results["alerts"]))
    for alert in results["alerts"]:
        print(alert)
