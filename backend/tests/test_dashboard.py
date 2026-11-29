"""Tests for dashboard statistics and recent activity endpoints."""

from fastapi.testclient import TestClient


def test_dashboard_stats_empty_database(client: TestClient) -> None:
    response = client.get("/api/v1/dashboard/stats")
    assert response.status_code == 200
    data = response.json()
    assert data["total_alerts"] == 0
    assert data["new_alerts"] == 0
    assert data["alerts_last_24h"] == 0
    assert data["alerts_by_severity"] == {}
    assert data["alerts_by_status"] == {}
    assert data["alerts_by_attack_type"] == {}
    assert data["recent_alerts"] == []


def test_dashboard_stats_reflects_database_records(client: TestClient) -> None:
    det = client.post(
        "/api/v1/detections/rules",
        json={
            "events": [
                {
                    "external_event_id": "d-1",
                    "rule_id": "R1",
                    "attack_type": "PortScan",
                    "severity": "low",
                    "detected_at": "2026-11-28T18:00:00Z",
                },
                {
                    "external_event_id": "d-2",
                    "rule_id": "R2",
                    "attack_type": "DDoS",
                    "severity": "high",
                    "detected_at": "2026-11-28T18:01:00Z",
                },
                {
                    "external_event_id": "d-3",
                    "rule_id": "R3",
                    "attack_type": "DDoS",
                    "severity": "high",
                    "detected_at": "2026-11-28T18:02:00Z",
                },
            ]
        },
    )
    assert det.status_code == 201
    alert_ids = det.json()["alert_ids"]

    patch_resp = client.patch(
        f"/api/v1/alerts/{alert_ids[0]}", json={"status": "resolved"}
    )
    assert patch_resp.status_code == 200

    stats_resp = client.get("/api/v1/dashboard/stats")
    assert stats_resp.status_code == 200
    stats = stats_resp.json()

    assert stats["total_alerts"] == 3
    assert stats["new_alerts"] == 2
    assert stats["alerts_last_24h"] == 3
    assert stats["alerts_by_severity"] == {"low": 1, "high": 2}
    assert stats["alerts_by_status"] == {"resolved": 1, "new": 2}
    assert stats["alerts_by_attack_type"] == {"PortScan": 1, "DDoS": 2}
    assert len(stats["recent_alerts"]) == 3


def test_dashboard_activity_shows_live_flow_and_unconfirmed_ml_prediction(
    client: TestClient,
) -> None:
    flow_response = client.post(
        "/api/v1/flows",
        json={
            "flows": [
                {
                    "external_flow_id": "live-flow-activity-1",
                    "src_ip": "192.168.1.13",
                    "dst_ip": "203.0.113.10",
                    "src_port": 51000,
                    "dst_port": 443,
                    "protocol": "TCP",
                    "first_seen": "2026-11-29T10:00:00Z",
                    "last_seen": "2026-11-29T10:00:02Z",
                    "packet_count": 5,
                    "byte_count": 300,
                }
            ]
        },
    )
    assert flow_response.status_code == 201

    detection_response = client.post(
        "/api/v1/detections/ml",
        json={
            "events": [
                {
                    "external_event_id": "live-ml-activity-1",
                    "external_flow_id": "live-flow-activity-1",
                    "model_name": "TRAWIQ-SGD",
                    "model_version": "V4",
                    "predicted_class": "DoS GoldenEye",
                    "attack_type": "DoS GoldenEye",
                    "classification_result": "unconfirmed_prediction",
                    "is_attack": None,
                    "confidence_score": 0.1667,
                    "detected_at": "2026-11-29T10:00:02Z",
                    "src_ip": "192.168.1.13",
                    "dst_ip": "203.0.113.10",
                    "src_port": 51000,
                    "dst_port": 443,
                    "protocol": "TCP",
                }
            ]
        },
    )
    assert detection_response.status_code == 201
    assert detection_response.json()["alerts_created"] == 0

    response = client.get("/api/v1/dashboard/activity?limit=10")
    assert response.status_code == 200
    data = response.json()

    assert data["total_flows"] == 1
    assert data["total_detections"] == 1
    assert data["recent_flows"][0]["external_flow_id"] == "live-flow-activity-1"
    assert data["recent_detections"][0]["predicted_class"] == "DoS GoldenEye"
    assert data["recent_detections"][0]["is_attack"] is None
