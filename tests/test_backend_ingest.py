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
