"""Tests for Rules and ML detection ingestion endpoints."""

from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db.models.alert import Alert
from app.db.models.detection_event import DetectionEvent


def _ingest_sample_flow(client: TestClient, ext_id: str = "flow-100") -> int:
    resp = client.post(
        "/api/v1/flows",
        json={
            "flows": [
                {
                    "external_flow_id": ext_id,
                    "src_ip": "192.168.1.50",
                    "dst_ip": "192.168.1.10",
                    "src_port": 51000,
                    "dst_port": 22,
                    "protocol": "TCP",
                    "first_seen": "2026-11-28T18:00:00Z",
                    "last_seen": "2026-11-28T18:00:05Z",
                    "packet_count": 30,
                    "byte_count": 4096,
                }
            ]
        },
    )
    assert resp.status_code == 201
    return resp.json()["flow_ids"][0]


def test_ingest_rules_detection_creates_alert(
    client: TestClient, db_session: Session
) -> None:
    flow_id = _ingest_sample_flow(client, "flow-rules-1")
    response = client.post(
        "/api/v1/detections/rules",
        json={
            "events": [
                {
                    "external_event_id": "rule-evt-1",
                    "external_flow_id": "flow-rules-1",
                    "rule_id": "R001",
                    "rule_name": "SSH Brute Force",
                    "attack_type": "Brute Force",
                    "severity": "high",
                    "confidence_score": 0.92,
                    "detected_at": "2026-11-28T18:00:06Z",
                    "recommended_action": "Review authentication logs.",
                    "evidence": {"failed_attempts": 15},
                }
            ]
        },
    )
    assert response.status_code == 201
    data = response.json()
    assert data["source"] == "rules"
    assert data["accepted_count"] == 1
    assert data["alerts_created"] == 1
    assert data["alerts_correlated"] == 0

    event = db_session.scalar(select(DetectionEvent))
    assert event is not None
    assert event.flow_id == flow_id
    assert event.src_ip == "192.168.1.50"
    assert event.alert_id == data["alert_ids"][0]


def test_ingest_ml_without_explicit_decision_preserves_event_only(
    client: TestClient, db_session: Session
) -> None:
    _ingest_sample_flow(client, "flow-ml-1")
    response = client.post(
        "/api/v1/detections/ml",
        json={
            "events": [
                {
                    "external_event_id": "ml-evt-1",
                    "external_flow_id": "flow-ml-1",
                    "model_name": "sgd_model_v2",
                    "model_version": "v2",
                    "predicted_class": "PortScan",
                    "confidence_score": 0.78,
                    "detected_at": "2026-11-28T18:00:07Z",
                }
            ]
        },
    )
    assert response.status_code == 201
    data = response.json()
    assert data["accepted_count"] == 1
    assert data["alerts_created"] == 0
    assert data["events_without_alert"] == 1

    assert db_session.scalar(select(func.count(DetectionEvent.id))) == 1
    assert db_session.scalar(select(func.count(Alert.id))) == 0


def test_ingest_ml_with_explicit_decision_and_duplicate_idempotency(
    client: TestClient, db_session: Session
) -> None:
    _ingest_sample_flow(client, "flow-ml-2")
    payload = {
        "events": [
            {
                "external_event_id": "ml-evt-2",
                "external_flow_id": "flow-ml-2",
                "model_name": "sgd_model_v2",
                "predicted_class": "DDoS",
                "attack_type": "DDoS",
                "classification_result": "attack",
                "is_attack": True,
                "severity": "critical",
                "confidence_score": 0.99,
                "detected_at": "2026-11-28T18:00:08Z",
            }
        ]
    }
    first = client.post("/api/v1/detections/ml", json=payload)
    assert first.status_code == 201
    assert first.json()["alerts_created"] == 1

    second = client.post("/api/v1/detections/ml", json=payload)
    assert second.status_code == 201
    assert second.json()["accepted_count"] == 0
    assert second.json()["duplicate_count"] == 1
    assert db_session.scalar(select(func.count(DetectionEvent.id))) == 1


def test_ingest_detection_unknown_flow_rejected(client: TestClient) -> None:
    response = client.post(
        "/api/v1/detections/rules",
        json={
            "events": [
                {
                    "external_event_id": "rule-bad-flow",
                    "external_flow_id": "does-not-exist",
                    "rule_id": "R001",
                    "attack_type": "PortScan",
                    "detected_at": "2026-11-28T18:00:08Z",
                }
            ]
        },
    )
    assert response.status_code == 422


def test_ingest_detection_invalid_payload_rejected(client: TestClient) -> None:
    response = client.post(
        "/api/v1/detections/ml",
        json={
            "events": [
                {
                    "model_name": "sgd_model_v2",
                    "predicted_class": "DDoS",
                    "confidence_score": 1.5,
                    "detected_at": "2026-11-28T18:00:08Z",
                }
            ]
        },
    )
    assert response.status_code == 422
