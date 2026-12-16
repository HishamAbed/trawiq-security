"""Unit tests for backend-owned SYN flood detection from packet telemetry."""
from datetime import datetime, timedelta, timezone

from app.services.sensor_detection import build_sensor_syn_flood_events


BASE = datetime(2026, 12, 16, 10, 0, 0, tzinfo=timezone.utc)


def packet(src, dst, sport, dport, flags, seq, ack, offset):
    return {
        "timestamp": (BASE + timedelta(seconds=offset)).isoformat(),
        "protocol": "TCP",
        "src_ip": src,
        "dst_ip": dst,
        "src_port": sport,
        "dst_port": dport,
        "layers": {
            "transport": {
                "name": "TCP",
                "flags": flags,
                "sequence_number": seq,
                "acknowledgment_number": ack,
            }
        },
    }


def test_backend_detects_syn_flood_from_packet_headers():
    packets = [
        packet("192.0.2.10", "198.51.100.20", 40000 + index, 443, "S", 1000 + index, 0, 0.0)
        for index in range(30)
    ]
    packets.append(packet("192.0.2.10", "198.51.100.20", 41000, 443, "S", 9000, 0, 0.5))

    events = build_sensor_syn_flood_events("sensor-test", packets)

    assert len(events) == 1
    event = events[0]
    assert event.rule_id == "TCP_SYN_FLOOD"
    assert event.attack_type == "TCP SYN Flood"
    assert event.severity.value == "high"
    assert event.evidence["syn_attempts"] >= 30
    assert event.evidence["incomplete_ratio"] >= 0.5
    assert event.external_event_id.startswith("sensor-rule-")


def test_backend_does_not_alert_when_tcp_handshakes_complete():
    packets = []
    for index in range(30):
        client_port = 40000 + index
        client_seq = 1000 + index
        server_seq = 5000 + index
        packets.extend([
            packet("192.0.2.10", "198.51.100.20", client_port, 443, "S", client_seq, 0, 0.0),
            packet("198.51.100.20", "192.0.2.10", 443, client_port, "SA", server_seq, client_seq + 1, 0.3),
            packet("192.0.2.10", "198.51.100.20", client_port, 443, "A", client_seq + 1, server_seq + 1, 0.4),
        ])

    assert build_sensor_syn_flood_events("sensor-test", packets) == []


def test_backend_ignores_non_tcp_and_missing_transport_metadata():
    packets = [
        {"timestamp": BASE.isoformat(), "protocol": "UDP", "src_ip": "192.0.2.1", "dst_ip": "198.51.100.1"},
        {"timestamp": BASE.isoformat(), "protocol": "TCP", "src_ip": "192.0.2.1", "dst_ip": "198.51.100.1"},
    ]
    assert build_sensor_syn_flood_events("sensor-test", packets) == []
