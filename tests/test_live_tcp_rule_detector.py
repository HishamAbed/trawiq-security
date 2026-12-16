"""Tests for streaming live TCP SYN-flood detection."""

from scapy.layers.inet import IP, TCP

from detection.live_tcp_rule_detector import LiveTCPRuleDetector


def test_live_syn_flood_requires_rate_and_incomplete_handshake_thresholds():
    detector = LiveTCPRuleDetector(
        window_seconds=1.0,
        syn_threshold=3,
        incomplete_ratio_threshold=0.5,
    )
    alerts = []
    for index in range(3):
        packet = (
            IP(src="192.0.2.10", dst="192.0.2.20")
            / TCP(sport=50000 + index, dport=443, flags="S", seq=100 + index)
        )
        packet.time = 1000.0 + index * 0.1
        alert = detector.process_packet(packet)
        if alert:
            alerts.append(alert)

    tick = IP(src="192.0.2.30", dst="192.0.2.20") / TCP(sport=60000, dport=443, flags="A")
    tick.time = 1000.3
    alert = detector.process_packet(tick)
    if alert:
        alerts.append(alert)

    assert len(alerts) == 1
    assert alerts[0]["rule_id"] == "TCP_SYN_FLOOD"
    assert alerts[0]["severity"] == "HIGH"
    assert alerts[0]["evidence"]["syn_attempts"] == 3
    assert alerts[0]["evidence"]["incomplete_ratio"] == 1.0


def test_live_syn_flood_does_not_alert_when_handshakes_complete():
    detector = LiveTCPRuleDetector(
        window_seconds=1.0,
        syn_threshold=2,
        incomplete_ratio_threshold=0.5,
    )
    for index in range(2):
        client_ip, server_ip = "192.0.2.10", "192.0.2.20"
        client_port, server_port = 50000 + index, 443
        client_seq = 100 + index
        syn = IP(src=client_ip, dst=server_ip) / TCP(
            sport=client_port, dport=server_port, flags="S", seq=client_seq
        )
        syn.time = 1000.0 + index * 0.1
        detector.process_packet(syn)
        syn_ack = IP(src=server_ip, dst=client_ip) / TCP(
            sport=server_port, dport=client_port, flags="SA",
            seq=500 + index, ack=client_seq + 1,
        )
        syn_ack.time = 1000.02 + index * 0.1
        detector.process_packet(syn_ack)
        ack = IP(src=client_ip, dst=server_ip) / TCP(
            sport=client_port, dport=server_port, flags="A",
            seq=client_seq + 1, ack=501 + index,
        )
        ack.time = 1000.04 + index * 0.1
        detector.process_packet(ack)

    tick = IP(src="192.0.2.30", dst="192.0.2.20") / TCP(sport=60000, dport=443, flags="A")
    tick.time = 1000.5
    assert detector.process_packet(tick) is None


def test_live_syn_flood_ignores_non_tcp_packets():
    detector = LiveTCPRuleDetector(syn_threshold=1)
    packet = IP(src="192.0.2.10", dst="192.0.2.20") / TCP(flags="S")
    packet.time = 1000.0
    assert detector.process_packet(packet) is None
