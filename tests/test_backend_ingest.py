"""Tests for the optional live-to-backend ingestion bridge."""

from detection.backend_ingest import BackendIngestClient


def sample_flow():
    return {
        "flow_id": 7,
        "version": 4,
        "protocol": "TCP",
        "src_ip": "192.168.1.13",
        "dst_ip": "203.0.113.10",
        "src_port": 51000,
        "dst_port": 443,
        "start_time": 1764432000.0,
        "last_seen": 1764432001.5,
        "fwd_packets": 3,
        "bwd_packets": 2,
        "fwd_bytes": 120,
        "bwd_bytes": 80,
        "fwd_ip_packet_lengths": [60, 60, 60],
        "bwd_ip_packet_lengths": [60, 60],
        "close_reason": "capture_stopped",
    }


def test_build_payloads_links_flow_and_unconfirmed_ml_prediction():
    flow = sample_flow()
    prediction = {
        "model_version": "V4",
        "predicted_label": "DoS GoldenEye",
        "confidence": 1 / 6,
        "decision_margin": 0.02,
        "probabilities": {"BENIGN": 0.0, "DoS GoldenEye": 1 / 6},
    }

    flow_payload, detection_payload = BackendIngestClient.build_payloads(
        flow, prediction
    )
    flow_record = flow_payload["flows"][0]
    event = detection_payload["events"][0]

    assert flow_record["external_flow_id"] == event["external_flow_id"]
    assert flow_record["packet_count"] == 5
    assert flow_record["byte_count"] == 300
    assert flow_record["protocol"] == "TCP"
    assert event["predicted_class"] == "DoS GoldenEye"
    assert event["is_attack"] is None
    assert event["classification_result"] == "unconfirmed_prediction"
    assert event["confidence_score"] == 1 / 6
    assert event["evidence"]["prediction_status"] == "unconfirmed"
    assert "Z" in event["detected_at"]


def test_benign_prediction_is_explicitly_non_attack():
    flow_payload, detection_payload = BackendIngestClient.build_payloads(
        sample_flow(),
        {
            "model_version": "V4",
            "predicted_label": "BENIGN",
            "confidence": 1.0,
            "probabilities": {"BENIGN": 1.0},
        },
    )

    event = detection_payload["events"][0]
    assert flow_payload["flows"][0]["external_flow_id"]
    assert event["is_attack"] is False
    assert event["attack_type"] is None
    assert event["classification_result"] == "benign"


def test_client_requires_sensor_api_key_for_valid_backend_url(monkeypatch):
    monkeypatch.delenv("TRAWIQ_INGEST_API_KEY", raising=False)
    monkeypatch.delenv("TRAWIQ_SENSOR_KEY", raising=False)
    try:
        BackendIngestClient("http://127.0.0.1:8000")
    except ValueError as error:
        assert "TRAWIQ_INGEST_API_KEY" in str(error)
    else:
        raise AssertionError("Expected missing sensor API key to be rejected")


def test_client_rejects_remote_plain_http_backend():
    try:
        BackendIngestClient("http://example.com", api_key="k" * 40)
    except ValueError as error:
        assert "HTTPS" in str(error)
    else:
        raise AssertionError("Expected remote HTTP backend to be rejected")


def test_client_rejects_invalid_backend_url():
    try:
        BackendIngestClient("localhost:8000")
    except ValueError as error:
        assert "http://" in str(error)
    else:
        raise AssertionError("Expected invalid backend URL to be rejected")


def test_sensor_heartbeat_sends_capture_counters_and_real_packet_headers(monkeypatch):
    client = BackendIngestClient(
        "http://127.0.0.1:8000",
        api_key="test-ingest-key-0123456789",
    )
    captured = {}

    def fake_post(path, payload):
        captured["path"] = path
        captured["payload"] = payload
        return {"requested_interface": "Wi-Fi"}

    monkeypatch.setattr(client, "_post", fake_post)
    telemetry = {
        "capture_state": "capturing",
        "packet_count": 12,
        "byte_count": 1024,
        "packets_per_second": 6.0,
        "bytes_per_second": 512.0,
        "last_packet_at": "2026-11-29T18:00:00Z",
        "recent_packets": [
            {
                "timestamp": "2026-11-29T18:00:00Z",
                "interface_name": "Wi-Fi",
                "direction": "OUTBOUND",
                "src_ip": "192.168.1.20",
                "dst_ip": "1.1.1.1",
                "src_port": 51515,
                "dst_port": 443,
                "protocol": "TCP",
                "length": 74,
            }
        ],
    }

    result = client.send_sensor_heartbeat(
        [{"name": "Wi-Fi", "can_capture": True}],
        "Wi-Fi",
        telemetry=telemetry,
    )

    assert result["requested_interface"] == "Wi-Fi"
    assert captured["path"] == "/api/v1/sensors/heartbeat"
    sent = captured["payload"]
    assert sent["capture_state"] == "capturing"
    assert sent["packet_count"] == 12
    assert sent["packets_per_second"] == 6.0
    assert sent["recent_packets"][0]["dst_ip"] == "1.1.1.1"



def test_ingest_rule_detection_posts_confirmed_rule_event():
    client = BackendIngestClient(
        "http://127.0.0.1:8000",
        api_key="test-ingest-key-0123456789",
    )
    captured = {}

    def fake_post(path, payload):
        captured["path"] = path
        captured["payload"] = payload
        return {"alerts_created": 1, "alert_ids": [42]}

    client._post = fake_post
    result = client.ingest_rule_detection(
        {
            "external_event_id": "trawiq-rule-test-event",
            "rule_id": "TCP_SYN_FLOOD",
            "rule_name": "TCP SYN Flood",
            "attack_type": "TCP SYN Flood",
            "severity": "HIGH",
            "timestamp": 1764432001.5,
            "src_ip": "192.0.2.10",
            "dst_ip": "192.0.2.20",
            "src_port": 51000,
            "dst_port": 443,
            "description": "Live SYN flood rule matched.",
            "evidence": {
                "syn_attempts": 30,
                "incomplete_handshakes": 24,
                "incomplete_ratio": 0.8,
                "capture_source": "live",
            },
        }
    )

    assert captured["path"] == "/api/v1/detections/rules"
    event = captured["payload"]["events"][0]
    assert event["rule_id"] == "TCP_SYN_FLOOD"
    assert event["is_attack"] is True
    assert event["classification_result"] == "rule_match"
    assert event["severity"] == "high"
    assert event["src_ip"] == "192.0.2.10"
    assert event["evidence"]["syn_attempts"] == 30
    assert result["alerts_created"] == 1


def test_client_accepts_paired_sensor_credential():
    client = BackendIngestClient(
        "https://api.example.test",
        sensor_key="paired-sensor-credential",
    )
    assert client.sensor_key == "paired-sensor-credential"
    assert client.api_key == ""
