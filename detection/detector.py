"""Integrated PCAP detection engine for TRAWIQ Security (Member 3)."""

import argparse
from pathlib import Path

from detection.alert_manager import AlertManager
from detection.arp_analyzer import analyze_pcap as analyze_arp
from detection.dns_analyzer import analyze_pcap as analyze_dns
from detection.icmp_analyzer import analyze_pcap as analyze_icmp
from detection.tcp_analyzer import analyze_pcap as analyze_tcp
from detection.udp_analyzer import analyze_pcap as analyze_udp


def run_detection(pcap_path, alert_output=None):
    """Run all protocol analyzers against one PCAP and merge their alerts.

    DNS is an application-layer classification and is therefore a subset of
    TCP/UDP packets; it is not added again to the total packet count.
    """
    path = Path(pcap_path)
    if not path.is_file():
        raise FileNotFoundError(f"PCAP file not found: {path}")

    tcp_results = analyze_tcp(path)
    udp_results = analyze_udp(path)
    icmp_results = analyze_icmp(path)
    arp_results = analyze_arp(path)
    dns_results = analyze_dns(path)

    alert_manager = AlertManager()
    alert_manager.add_many(tcp_results.get("alerts", []))
    alert_manager.add_many(udp_results.get("alerts", []))
    alert_manager.add_many(icmp_results.get("alerts", []))
    alert_manager.add_many(arp_results.get("alerts", []))
    alert_manager.add_many(dns_results.get("alerts", []))

    packet_counts = {
        "TCP": tcp_results["total_packets"],
        "UDP": udp_results["total_packets"],
        "ICMP": icmp_results["icmpv4_packets"],
        "ICMPv6": icmp_results["icmpv6_packets"],
        "ARP": arp_results["total_packets"],
    }

    results = {
        "pcap_path": str(path),
        "packet_counts": packet_counts,
        "total_packets": sum(packet_counts.values()),
        "protocol_results": {
            "tcp": tcp_results,
            "udp": udp_results,
            "icmp": icmp_results,
            "arp": arp_results,
            "dns": dns_results,
        },
        "alerts": alert_manager.get_alerts(),
        "alert_summary": alert_manager.summary(),
    }

    if alert_output:
        alert_manager.save_json(alert_output)

    return results


def print_report(results):
    print("=" * 72)
    print("TRAWIQ SECURITY - INTEGRATED DETECTION REPORT")
    print("=" * 72)
    print("PCAP:", results["pcap_path"])
    print("Total packets:", results["total_packets"])
    print("\nProtocol distribution:")
    for protocol, count in results["packet_counts"].items():
        print(f"  {protocol}: {count}")

    protocols = results["protocol_results"]
    print("\nDNS application-layer view:")
    print(f"  DNS packets: {protocols['dns']['dns_packets']}")
    print(f"  Queries: {protocols['dns']['queries']}")
    print(f"  Responses: {protocols['dns']['responses']}")

    summary = results["alert_summary"]
    print("\nAlert summary:")
    print("  Total:", summary["total"])
    for severity, count in summary["by_severity"].items():
        if count:
            print(f"  {severity}: {count}")

    print("\nAlerts:")
    if not results["alerts"]:
        print("  No detection rules were triggered.")
    else:
        for alert in results["alerts"]:
            print(
                f"  [{alert['severity']}] {alert['protocol']} / {alert['type']} "
                f"| source={alert['source']} | destination={alert['destination']} "
                f"| {alert['description']}"
            )
    print("\nDetection completed.")


def main():
    parser = argparse.ArgumentParser(
        description="TRAWIQ Security - Integrated Network Detection Engine"
    )
    parser.add_argument(
        "--pcap",
        default="data/processed/live_capture.pcap",
        help="PCAP file to analyze",
    )
    parser.add_argument(
        "--alerts-json",
        default=None,
        help="Optional path to export normalized alerts as JSON",
    )
    args = parser.parse_args()

    results = run_detection(args.pcap, alert_output=args.alerts_json)
    print_report(results)


if __name__ == "__main__":
    main()
