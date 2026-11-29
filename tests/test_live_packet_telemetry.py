"""Tests for extracting real packet headers from Scapy capture objects."""

from types import SimpleNamespace

from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether, ARP
from scapy.packet import Raw

from detection.live_packet_telemetry import summarize_packet


def test_summarize_outbound_tcp_packet_includes_headers_not_payload():
    interface = SimpleNamespace(name="Wi-Fi", ip="192.168.1.25", mac="00:11:22:33:44:55")
    packet = (
        Ether(src="00:11:22:33:44:55", dst="aa:bb:cc:dd:ee:ff")
        / IP(src="192.168.1.25", dst="1.1.1.1")
        / TCP(sport=51515, dport=443)
        / Raw(load=b"PRIVATE-PAYLOAD")
    )

    event = summarize_packet(packet, interface)

    assert event["interface_name"] == "Wi-Fi"
    assert event["direction"] == "OUTBOUND"
    assert event["src_ip"] == "192.168.1.25"
    assert event["dst_ip"] == "1.1.1.1"
    assert event["src_port"] == 51515
    assert event["dst_port"] == 443
    assert event["protocol"] == "TCP"
    assert event["length"] == len(packet)
    assert event["layers"]["frame"]["captured_length"] == len(packet)
    assert event["layers"]["ethernet"]["source_mac"] == "00:11:22:33:44:55"
    assert event["layers"]["network"]["name"] == "IPv4"
    assert event["layers"]["network"]["ttl"] == 64
    assert event["layers"]["transport"]["name"] == "TCP"
    assert event["layers"]["transport"]["source_port"] == 51515
    assert event["layers"]["transport"]["destination_port"] == 443
    assert event["layers"]["transport"]["flags"] == "S"
    assert "PRIVATE-PAYLOAD" not in repr(event)
    assert "payload" not in event


def test_summarize_inbound_arp_packet():
    interface = SimpleNamespace(name="Wi-Fi", ip="192.168.1.25", mac="00:11:22:33:44:55")
    packet = (
        Ether(src="aa:bb:cc:dd:ee:ff", dst="00:11:22:33:44:55")
        / ARP(
            op=1,
            hwsrc="aa:bb:cc:dd:ee:ff",
            psrc="192.168.1.1",
            hwdst="00:00:00:00:00:00",
            pdst="192.168.1.25",
        )
    )

    event = summarize_packet(packet, interface)

    assert event["direction"] == "INBOUND"
    assert event["src_ip"] == "192.168.1.1"
    assert event["dst_ip"] == "192.168.1.25"
    assert event["protocol"] == "ARP"
    assert event["src_port"] is None
    assert event["layers"]["network"]["name"] == "ARP"
    assert event["layers"]["network"]["operation"] == 1
    assert event["layers"]["network"]["sender_ip"] == "192.168.1.1"


def test_summarize_udp_packet_exposes_transport_and_network_headers():
    from scapy.layers.inet import UDP

    interface = SimpleNamespace(name="Wi-Fi", ip="192.168.1.25", mac="00:11:22:33:44:55")
    packet = (
        Ether(src="00:11:22:33:44:55", dst="aa:bb:cc:dd:ee:ff")
        / IP(src="192.168.1.25", dst="8.8.8.8", ttl=55)
        / UDP(sport=53000, dport=53)
    )

    event = summarize_packet(packet, interface)

    assert event["protocol"] == "UDP"
    assert event["layers"]["network"]["name"] == "IPv4"
    assert event["layers"]["network"]["ttl"] == 55
    assert event["layers"]["transport"]["name"] == "UDP"
    assert event["layers"]["transport"]["source_port"] == 53000
    assert event["layers"]["transport"]["destination_port"] == 53
    assert "length" in event["layers"]["transport"]
    assert "payload" not in event
