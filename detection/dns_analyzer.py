"""DNS query/response analysis and conservative tunneling indicators."""

import math
from collections import Counter, defaultdict

from scapy.all import PcapReader, DNS, UDP, TCP

from detection._utils import ensure_pcap_exists, get_ip_pair, peak_event_count
from detection.rules import (
    DNS_QUERY_WINDOW_SECONDS,
    DNS_QUERY_BURST_THRESHOLD,
    DNS_NXDOMAIN_WINDOW_SECONDS,
    DNS_NXDOMAIN_THRESHOLD,
    DNS_TUNNEL_WINDOW_SECONDS,
    DNS_TUNNEL_MIN_SUSPICIOUS_QUERIES,
    DNS_TUNNEL_LABEL_MIN_LENGTH,
    DNS_TUNNEL_ENTROPY_THRESHOLD,
    DNS_LONG_NAME_LENGTH,
    RULE_DESCRIPTIONS,
)


def _decode_qname(dns_layer):
    question = getattr(dns_layer, "qd", None)
    if question is None:
        return None
    value = getattr(question, "qname", None)
    if value is None:
        return None
    if isinstance(value, bytes):
        value = value.decode("utf-8", errors="replace")
    return str(value).rstrip(".").lower()


def _shannon_entropy(value):
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum(
        (count / length) * math.log2(count / length)
        for count in counts.values()
    )


def _is_tunnel_like_name(qname, min_label_length, entropy_threshold):
    if not qname:
        return False
    labels = qname.split(".")
    return any(
        len(label) >= min_label_length
        and _shannon_entropy(label) >= entropy_threshold
        for label in labels
    )


def analyze_pcap(
    pcap_path,
    query_window_seconds=DNS_QUERY_WINDOW_SECONDS,
    query_burst_threshold=DNS_QUERY_BURST_THRESHOLD,
    nxdomain_window_seconds=DNS_NXDOMAIN_WINDOW_SECONDS,
    nxdomain_threshold=DNS_NXDOMAIN_THRESHOLD,
    tunnel_window_seconds=DNS_TUNNEL_WINDOW_SECONDS,
    tunnel_min_suspicious_queries=DNS_TUNNEL_MIN_SUSPICIOUS_QUERIES,
    tunnel_label_min_length=DNS_TUNNEL_LABEL_MIN_LENGTH,
    tunnel_entropy_threshold=DNS_TUNNEL_ENTROPY_THRESHOLD,
    long_name_length=DNS_LONG_NAME_LENGTH,
):
    """Analyze DNS questions, NXDOMAIN responses, query rates and names."""
    path = ensure_pcap_exists(pcap_path)
    dns_packets = 0
    queries = 0
    responses = 0
    nxdomain_responses = 0
    query_type_counts = Counter()
    query_events = defaultdict(list)
    nxdomain_events = defaultdict(list)
    tunnel_events = defaultdict(list)
    long_names = []
    top_queries = Counter()

    with PcapReader(str(path)) as packets:
        for packet in packets:
            if DNS not in packet:
                continue
            src_ip, dst_ip = get_ip_pair(packet)
            if src_ip is None or dst_ip is None:
                continue

            dns_layer = packet[DNS]
            timestamp = float(packet.time)
            dns_packets += 1
            is_response = bool(int(dns_layer.qr))
            qname = _decode_qname(dns_layer)

            if is_response:
                responses += 1
                if int(dns_layer.rcode) == 3:
                    nxdomain_responses += 1
                    # The response destination is the client that received NXDOMAIN.
                    nxdomain_events[dst_ip].append(timestamp)
                continue

            queries += 1
            client_ip = src_ip
            query_events[client_ip].append(timestamp)
            if qname:
                top_queries[qname] += 1
                qtype = int(getattr(dns_layer.qd, "qtype", 0))
                query_type_counts[qtype] += 1

                if len(qname) >= long_name_length:
                    long_names.append((client_ip, qname, timestamp))

                if _is_tunnel_like_name(
                    qname,
                    tunnel_label_min_length,
                    tunnel_entropy_threshold,
                ):
                    tunnel_events[client_ip].append((timestamp, qname))

    alerts = []

    for client_ip, timestamps in query_events.items():
        peak, peak_time = peak_event_count(timestamps, query_window_seconds)
        if peak >= query_burst_threshold:
            alerts.append({
                "type": "DNS_QUERY_BURST",
                "protocol": "DNS",
                "severity": "MEDIUM",
                "source": client_ip,
                "destination": None,
                "timestamp": peak_time,
                "description": RULE_DESCRIPTIONS["DNS_QUERY_BURST"],
                "evidence": {
                    "queries_in_window": peak,
                    "window_seconds": query_window_seconds,
                    "threshold": query_burst_threshold,
                },
            })

    for client_ip, timestamps in nxdomain_events.items():
        peak, peak_time = peak_event_count(timestamps, nxdomain_window_seconds)
        if peak >= nxdomain_threshold:
            alerts.append({
                "type": "DNS_NXDOMAIN_BURST",
                "protocol": "DNS",
                "severity": "MEDIUM",
                "source": None,
                "destination": client_ip,
                "timestamp": peak_time,
                "description": RULE_DESCRIPTIONS["DNS_NXDOMAIN_BURST"],
                "evidence": {
                    "nxdomain_responses_in_window": peak,
                    "window_seconds": nxdomain_window_seconds,
                    "threshold": nxdomain_threshold,
                },
            })

    # A very long query name is a review indicator, not proof of tunneling.
    for client_ip, qname, timestamp in long_names:
        alerts.append({
            "type": "DNS_LONG_QUERY_NAME",
            "protocol": "DNS",
            "severity": "LOW",
            "source": client_ip,
            "destination": None,
            "timestamp": timestamp,
            "description": RULE_DESCRIPTIONS["DNS_LONG_QUERY_NAME"],
            "evidence": {"query_name": qname, "query_name_length": len(qname)},
        })

    for client_ip, events in tunnel_events.items():
        ordered = sorted(events, key=lambda item: item[0])
        # Count unique suspicious names in any time window.
        left = 0
        best_count = 0
        best_time = None
        for right, (timestamp, _) in enumerate(ordered):
            while ordered[left][0] < timestamp - tunnel_window_seconds:
                left += 1
            unique_names = {name for _, name in ordered[left:right + 1]}
            if len(unique_names) > best_count:
                best_count = len(unique_names)
                best_time = timestamp
        if best_count >= tunnel_min_suspicious_queries:
            alerts.append({
                "type": "DNS_TUNNELING_SUSPECTED",
                "protocol": "DNS",
                "severity": "HIGH",
                "source": client_ip,
                "destination": None,
                "timestamp": best_time,
                "description": RULE_DESCRIPTIONS["DNS_TUNNELING_SUSPECTED"],
                "evidence": {
                    "unique_long_high_entropy_queries": best_count,
                    "window_seconds": tunnel_window_seconds,
                    "threshold": tunnel_min_suspicious_queries,
                    "sample_names": [name for _, name in ordered[:5]],
                },
            })

    return {
        "protocol": "DNS",
        "dns_packets": dns_packets,
        "queries": queries,
        "responses": responses,
        "nxdomain_responses": nxdomain_responses,
        "query_type_counts": {
            str(qtype): count for qtype, count in sorted(query_type_counts.items())
        },
        "top_queries": top_queries.most_common(10),
        "alerts": alerts,
    }


if __name__ == "__main__":
    results = analyze_pcap("data/processed/live_capture.pcap")
    print("TRAWIQ SECURITY - DNS ANALYSIS")
    print("DNS packets:", results["dns_packets"])
    print("Queries:", results["queries"])
    print("Responses:", results["responses"])
    print("NXDOMAIN responses:", results["nxdomain_responses"])
    print("Alerts:", len(results["alerts"]))
    for alert in results["alerts"]:
        print(alert)
