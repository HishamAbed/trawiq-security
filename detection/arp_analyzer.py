"""ARP behavior analysis with conflict and scan indicators."""

from collections import Counter, defaultdict

from scapy.all import PcapReader, ARP

from detection._utils import ensure_pcap_exists, peak_event_count, peak_unique_count
from detection.rules import (
    ARP_SCAN_WINDOW_SECONDS,
    ARP_SCAN_TARGET_THRESHOLD,
    ARP_GRATUITOUS_WINDOW_SECONDS,
    ARP_GRATUITOUS_THRESHOLD,
    RULE_DESCRIPTIONS,
)


def analyze_pcap(
    pcap_path,
    scan_window_seconds=ARP_SCAN_WINDOW_SECONDS,
    scan_target_threshold=ARP_SCAN_TARGET_THRESHOLD,
    gratuitous_window_seconds=ARP_GRATUITOUS_WINDOW_SECONDS,
    gratuitous_threshold=ARP_GRATUITOUS_THRESHOLD,
):
    """Analyze ARP requests/replies, IP-MAC bindings, scans and bursts."""
    path = ensure_pcap_exists(pcap_path)
    total_packets = 0
    operation_counts = Counter()
    ip_to_macs = defaultdict(set)
    scan_events = defaultdict(list)
    gratuitous_events = defaultdict(list)

    with PcapReader(str(path)) as packets:
        for packet in packets:
            if ARP not in packet:
                continue
            arp = packet[ARP]
            timestamp = float(packet.time)
            operation = int(arp.op)
            src_mac = str(arp.hwsrc).lower()
            src_ip = str(arp.psrc)
            dst_ip = str(arp.pdst)

            total_packets += 1
            operation_counts[operation] += 1

            if src_ip and src_ip != "0.0.0.0" and src_mac:
                ip_to_macs[src_ip].add(src_mac)

            # ARP request: one sender asks for the MAC of pdst.
            if operation == 1 and src_mac and dst_ip:
                scan_events[src_mac].append((timestamp, dst_ip))

            # Gratuitous ARP announcement/probe commonly has psrc == pdst.
            if src_ip and src_ip == dst_ip and src_mac:
                gratuitous_events[src_mac].append(timestamp)

    alerts = []

    for ip_address, mac_addresses in ip_to_macs.items():
        if len(mac_addresses) > 1:
            alerts.append({
                "type": "ARP_IP_MAC_CONFLICT",
                "protocol": "ARP",
                "severity": "HIGH",
                "source": None,
                "destination": ip_address,
                "timestamp": None,
                "description": RULE_DESCRIPTIONS["ARP_IP_MAC_CONFLICT"],
                "evidence": {"mac_addresses": sorted(mac_addresses)},
            })

    for mac_address, events in scan_events.items():
        peak, peak_time = peak_unique_count(events, scan_window_seconds)
        if peak >= scan_target_threshold:
            alerts.append({
                "type": "ARP_SCAN",
                "protocol": "ARP",
                "severity": "MEDIUM",
                "source": mac_address,
                "destination": None,
                "timestamp": peak_time,
                "description": RULE_DESCRIPTIONS["ARP_SCAN"],
                "evidence": {
                    "unique_target_ips": peak,
                    "window_seconds": scan_window_seconds,
                    "threshold": scan_target_threshold,
                },
            })

    for mac_address, timestamps in gratuitous_events.items():
        peak, peak_time = peak_event_count(timestamps, gratuitous_window_seconds)
        if peak >= gratuitous_threshold:
            alerts.append({
                "type": "ARP_GRATUITOUS_BURST",
                "protocol": "ARP",
                "severity": "LOW",
                "source": mac_address,
                "destination": None,
                "timestamp": peak_time,
                "description": RULE_DESCRIPTIONS["ARP_GRATUITOUS_BURST"],
                "evidence": {
                    "announcements_in_window": peak,
                    "window_seconds": gratuitous_window_seconds,
                    "threshold": gratuitous_threshold,
                },
            })

    return {
        "protocol": "ARP",
        "total_packets": total_packets,
        "requests": operation_counts.get(1, 0),
        "replies": operation_counts.get(2, 0),
        "other_operations": {
            str(op): count for op, count in operation_counts.items() if op not in (1, 2)
        },
        "ip_mac_mappings": {
            ip: sorted(macs) for ip, macs in sorted(ip_to_macs.items())
        },
        "alerts": alerts,
    }


if __name__ == "__main__":
    results = analyze_pcap("data/processed/live_capture.pcap")
    print("TRAWIQ SECURITY - ARP ANALYSIS")
    print("ARP packets:", results["total_packets"])
    print("Requests:", results["requests"])
    print("Replies:", results["replies"])
    print("Alerts:", len(results["alerts"]))
    for alert in results["alerts"]:
        print(alert)
