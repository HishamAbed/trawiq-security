"""Deterministic, offline explanations for TRAWIQ Security alerts.

This module does not claim to be an LLM. It turns detection metadata into
analyst-friendly context and defensive next steps without sending telemetry
outside the monitored environment.
"""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any

_RULES: dict[str, dict[str, Any]] = {
    "TCP_SYN_FLOOD": {
        "title": "Possible TCP SYN flood",
        "why": "A high rate of TCP SYN attempts with an elevated incomplete-handshake ratio was observed.",
        "actions": [
            "Check the source distribution and destination service.",
            "Correlate SYN, SYN-ACK, and ACK counts over the same time window.",
            "Apply rate limiting or upstream DDoS protection only after validating the traffic.",
        ],
    },
    "SYN_FLOOD": {
        "title": "Possible TCP SYN flood",
        "why": "A high rate of TCP SYN attempts with an elevated incomplete-handshake ratio was observed.",
        "actions": [
            "Check the source distribution and destination service.",
            "Correlate SYN, SYN-ACK, and ACK counts over the same time window.",
            "Apply rate limiting or upstream DDoS protection only after validating the traffic.",
        ],
    },
    "UDP_FLOOD": {
        "title": "Possible UDP flood",
        "why": "An unusually high UDP packet rate from one source to one destination was observed.",
        "actions": [
            "Identify the destination port and whether the service is expected to receive this volume.",
            "Compare packet rate and byte rate with the normal baseline.",
            "Use upstream filtering or service-level rate limits if the traffic is confirmed malicious.",
        ],
    },
    "UDP_DISTRIBUTED_FLOOD": {
        "title": "Possible distributed UDP flood",
        "why": "A high aggregate UDP packet rate from multiple sources toward one destination was observed.",
        "actions": [
            "Group traffic by source network and destination port.",
            "Check whether the destination service is degraded.",
            "Escalate to the network provider if the traffic saturates the uplink.",
        ],
    },
    "UDP_PORT_SCAN": {
        "title": "Possible UDP port scan",
        "why": "One source contacted many UDP destination ports on the same host in a short period.",
        "actions": [
            "Review the destination ports and whether the source is an approved scanner.",
            "Correlate with firewall denies and subsequent TCP connections.",
            "Restrict the source only after confirming it is unauthorized.",
        ],
    },
    "ICMP_ECHO_FLOOD": {
        "title": "Possible ICMP echo flood",
        "why": "An unusually high rate of ICMP or ICMPv6 echo requests toward one destination was observed.",
        "actions": [
            "Check echo-request rate and destination availability.",
            "Compare the activity with monitoring or inventory scanners.",
            "Apply ICMP rate limits if the traffic is not operationally required.",
        ],
    },
    "ICMP_PING_SWEEP": {
        "title": "Possible ICMP ping sweep",
        "why": "One source sent echo requests to many destination hosts in a short period.",
        "actions": [
            "Review the number and range of destination addresses.",
            "Check whether the source belongs to an approved discovery tool.",
            "Correlate with connection attempts to discovered hosts.",
        ],
    },
    "ARP_IP_MAC_CONFLICT": {
        "title": "Possible ARP spoofing or address conflict",
        "why": "The same IPv4 address was advertised by multiple MAC addresses.",
        "actions": [
            "Inspect the ARP replies and map each MAC address to a switch port.",
            "Check DHCP leases and the gateway's ARP table.",
            "Do not change ARP bindings until the legitimate host is identified.",
        ],
    },
    "ARP_SCAN": {
        "title": "Possible ARP host discovery",
        "why": "One MAC address queried many IPv4 destinations in a short period.",
        "actions": [
            "Verify whether the source is an approved inventory or discovery device.",
            "Review the queried subnet and correlate with other scan indicators.",
            "Apply segmentation or access controls if the activity is unauthorized.",
        ],
    },
    "DNS_QUERY_BURST": {
        "title": "Unusual DNS query burst",
        "why": "A client generated an unusually high number of DNS queries in the configured time window.",
        "actions": [
            "Group queries by client and queried domain.",
            "Check for retry loops, misconfigured clients, or automated discovery.",
            "Inspect domain reputation and endpoint telemetry before blocking domains.",
        ],
    },
    "DNS_NXDOMAIN_BURST": {
        "title": "Unusual DNS NXDOMAIN burst",
        "why": "A client received an unusually high number of non-existent-domain responses.",
        "actions": [
            "Review queried names for random-looking or rapidly changing subdomains.",
            "Check endpoint processes and DNS resolver logs.",
            "Correlate with possible domain-generation or malware indicators.",
        ],
    },
    "DNS_LONG_QUERY_NAME": {
        "title": "Unusually long DNS query name",
        "why": "A DNS query name exceeded the configured length threshold.",
        "actions": [
            "Inspect the full query name and identify unusually long labels.",
            "Check whether the domain is part of an approved security or telemetry service.",
            "Correlate repeated queries with endpoint process and network activity.",
        ],
    },
    "DNS_TUNNELING_SUSPECTED": {
        "title": "Possible DNS tunneling",
        "why": "Repeated long, high-entropy DNS labels may indicate data encoding inside DNS queries.",
        "actions": [
            "Preserve DNS query logs and identify the requesting endpoint.",
            "Review label length, entropy, query frequency, and destination domain.",
            "Investigate the endpoint before blocking the domain or isolating the host.",
        ],
    },
}

_ML_LABELS: dict[str, dict[str, Any]] = {
    "BENIGN": {
        "title": "Model classified the flow as benign",
        "why": "The ML model assigned the BENIGN class to this flow. This is not proof that the traffic is safe.",
        "actions": [
            "Keep normal monitoring enabled.",
            "Review the flow if independent rule-based alerts or endpoint signals exist.",
        ],
    },
    "DDoS": {
        "title": "Model classified the flow as DDoS",
        "why": "The ML model classified this flow as Distributed Denial of Service related.",
        "actions": [
            "Correlate this prediction with packet rates, destination concentration, and multiple source addresses.",
            "Check service availability and upstream bandwidth.",
            "Treat this as a lead for investigation, not a confirmed incident by itself.",
        ],
    },
    "PortScan": {
        "title": "Model classified the flow as port scanning",
        "why": "The ML model classified this flow as PortScan-related activity.",
        "actions": [
            "Review destination ports and the number of contacted hosts.",
            "Check whether the source is an approved vulnerability scanner.",
            "Correlate with firewall and authentication logs.",
        ],
    },
}

def _text(value: Any, default: str = "Not provided") -> str:
    if value is None:
        return default
    result = str(value).strip()
    return result if result else default


def explain_alert(alert: Mapping[str, Any]) -> dict[str, Any]:
    """Return a structured, evidence-aware explanation for one alert.

    The function is deterministic and offline. It never upgrades severity,
    confirms an incident, or treats an ML prediction as ground truth.
    """
    if not isinstance(alert, Mapping):
        raise TypeError("alert must be a mapping")

    rule_id = _text(alert.get("rule_id") or alert.get("type"), "").upper()
    attack_type = _text(alert.get("attack_type") or alert.get("predicted_class"), "")
    lookup_key = rule_id or attack_type.upper()
    template = _RULES.get(lookup_key) or _ML_LABELS.get(attack_type)

    if template is None:
        title = attack_type or rule_id or "Unclassified security alert"
        why = _text(alert.get("description"), "No rule-specific explanation is available.")
        actions = [
            "Review the raw evidence and the detection rule or model that produced this alert.",
            "Correlate the source, destination, protocol, and timestamp with firewall and endpoint logs.",
            "Do not block or isolate assets based only on this automated explanation.",
        ]
    else:
        title = template["title"]
        why = template["why"]
        actions = list(template["actions"])

    evidence = alert.get("evidence")
    if not isinstance(evidence, Mapping):
        evidence = alert.get("evidence_summary")
    if not isinstance(evidence, Mapping):
        evidence = {}

    context = {
        "severity": _text(alert.get("severity"), "UNKNOWN").upper(),
        "source": _text(alert.get("source") or alert.get("src_ip")),
        "destination": _text(alert.get("destination") or alert.get("dst_ip")),
        "protocol": _text(alert.get("protocol"), "UNKNOWN").upper(),
        "timestamp": _text(alert.get("timestamp") or alert.get("first_seen")),
        "attack_type": attack_type or rule_id or "UNKNOWN",
    }

    return {
        "title": title,
        "summary": why,
        "context": context,
        "evidence": dict(evidence),
        "recommended_actions": actions,
        "limitations": [
            "This is a deterministic explanation of available alert metadata, not an autonomous incident verdict.",
            "Rule thresholds and ML predictions can produce false positives and must be validated against surrounding telemetry.",
        ],
    }


if __name__ == "__main__":
    sample = {
        "rule_id": "TCP_SYN_FLOOD",
        "severity": "HIGH",
        "source": "192.0.2.10:51514",
        "destination": "198.51.100.20:443",
        "protocol": "TCP",
        "description": "High SYN rate and incomplete handshakes.",
        "evidence": {"syn_count": 120, "incomplete_ratio": 0.82},
    }
    import json
    print(json.dumps(explain_alert(sample), indent=2))
