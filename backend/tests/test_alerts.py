"""Tests for Alert listing, filtering, details, and status updates."""

from fastapi.testclient import TestClient


def _seed_alerts(client: TestClient) -> list[int]:
    flow_resp = client.post(
        "/api/v1/flows",
        json={
            "flows": [
                {
                    "external_flow_id": "f-1",
                    "src_ip": "192.168.1.50",
                    "dst_ip": "192.168.1.10",
                    "src_port": 50001,
                    "dst_port": 22,
                    "protocol": "TCP",
                    "first_seen": "2026-11-28T10:00:00Z",
                    "last_seen": "2026-11-28T10:00:10Z",
                    "packet_count": 20,
                    "byte_count": 2000,
                },
                {
                    "external_flow_id": "f-2",
                    "src_ip": "192.168.1.60",
                    "dst_ip": "192.168.1.20",
                    "src_port": 50002,
                    "dst_port": 80,
                    "protocol": "TCP",
                    "first_seen": "2026-11-28T12:00:00Z",
                    "last_seen": "2026-11-28T12:00:10Z",
                    "packet_count": 100,
                    "byte_count": 50000,
                },
            ]
        },
    )
    assert flow_resp.status_code == 201

    det_resp = client.post(
        "/api/v1/detections/rules",
        json={
            "events": [
                {
                    "external_event_id": "e-1",
                    "external_flow_id": "f-1",
                    "rule_id": "R1",
                    "attack_type": "Brute Force",
                    "severity": "high",
                    "detected_at": "2026-11-28T10:00:11Z",
                },
                {
                    "external_event_id": "e-2",
                    "external_flow_id": "f-2",
                    "rule_id": "R2",
                    "attack_type": "DDoS",
                    "severity": "critical",
                    "detected_at": "2026-11-28T12:00:11Z",
                },
            ]
        },
    )
    assert det_resp.status_code == 201
    return det_resp.json()["alert_ids"]


def test_list_filter_and_paginate_alerts(client: TestClient) -> None:
    alert_ids = _seed_alerts(client)
    assert len(alert_ids) == 2

    all_resp = client.get("/api/v1/alerts?limit=1&offset=0&sort_by=id&sort_order=asc")
    assert all_resp.status_code == 200
    all_data = all_resp.json()
    assert all_data["total"] == 2
    assert len(all_data["items"]) == 1
    assert all_data["items"][0]["id"] == alert_ids[0]

    filtered = client.get("/api/v1/alerts?severity=critical&src_ip=192.168.1.60")
    assert filtered.status_code == 200
    assert filtered.json()["total"] == 1
    assert filtered.json()["items"][0]["attack_type"] == "DDoS"

    date_filtered = client.get(
        "/api/v1/alerts?start_date=2026-11-28T11:00:00Z&end_date=2026-11-28T13:00:00Z"
    )
    assert date_filtered.status_code == 200
    assert date_filtered.json()["total"] == 1
    assert date_filtered.json()["items"][0]["attack_type"] == "DDoS"


def test_get_alert_detail_and_missing_404(client: TestClient) -> None:
    alert_ids = _seed_alerts(client)

    detail = client.get(f"/api/v1/alerts/{alert_ids[0]}")
    assert detail.status_code == 200
    data = detail.json()
    assert data["id"] == alert_ids[0]
    assert len(data["detection_events"]) == 1
    assert data["detection_events"][0]["external_event_id"] == "e-1"

    missing = client.get("/api/v1/alerts/999999")
    assert missing.status_code == 404


def test_update_alert_status_and_validation(client: TestClient) -> None:
    alert_ids = _seed_alerts(client)

    updated = client.patch(
        f"/api/v1/alerts/{alert_ids[0]}",
        json={"status": "investigating"},
    )
    assert updated.status_code == 200
    assert updated.json()["status"] == "investigating"

    invalid = client.patch(
        f"/api/v1/alerts/{alert_ids[0]}",
        json={"status": "not_a_valid_status"},
    )
    assert invalid.status_code == 422

    missing = client.patch(
        "/api/v1/alerts/999999",
        json={"status": "resolved"},
    )
    assert missing.status_code == 404
