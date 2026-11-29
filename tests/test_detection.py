"""Focused integration tests for the protocol detection entry point."""

import json
from pathlib import Path

import pytest
from scapy.all import Ether, IP, TCP, wrpcap

from detection.detector import run_detection


def write_pcap(tmp_path: Path, packets) -> Path:
    path = tmp_path / "detection-test.pcap"
    wrpcap(str(path), packets)
    return path


def test_run_detection_rejects_missing_pcap(tmp_path):
    with pytest.raises(FileNotFoundError):
        run_detection(tmp_path / "missing.pcap")


def test_run_detection_counts_packets_and_exports_alert_json(tmp_path):
    packets = [
        Ether() / IP(src="192.0.2.10", dst="198.51.100.10")
        / TCP(sport=40000, dport=443, flags="S", seq=100)
    ]
    pcap = write_pcap(tmp_path, packets)
    output = tmp_path / "reports" / "alerts.json"

    result = run_detection(pcap, alert_output=output)

    assert result["packet_counts"]["TCP"] == 1
    assert result["total_packets"] == 1
    assert output.is_file()

    payload = json.loads(output.read_text(encoding="utf-8"))
    assert payload["summary"]["total"] == len(payload["alerts"])
    assert isinstance(payload["alerts"], list)


def test_dns_is_not_double_counted_in_total_packets(tmp_path):
    from scapy.all import DNS, DNSQR, UDP

    packets = [
        Ether() / IP(src="192.0.2.20", dst="192.0.2.53")
        / UDP(sport=53000, dport=53)
        / DNS(rd=1, qd=DNSQR(qname="example.test"))
    ]
    pcap = write_pcap(tmp_path, packets)

    result = run_detection(pcap)

    assert result["packet_counts"]["UDP"] == 1
    assert result["protocol_results"]["dns"]["queries"] == 1
    assert result["total_packets"] == 1
