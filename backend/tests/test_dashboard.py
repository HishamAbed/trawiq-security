"""Tests for dashboard statistics endpoint."""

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
