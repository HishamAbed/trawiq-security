"""Tests for network flow ingestion endpoint and persistence."""

from fastapi.testclient import TestClient
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db.models.flow import NetworkFlow


def _sample_flow(external_flow_id: str = "flow-1") -> dict:
    return {
        "external_flow_id": external_flow_id,
        "src_ip": "192.168.1.50",
        "dst_ip": "192.168.1.10",
        "src_port": 54321,
        "dst_port": 22,
        "protocol": "tcp",
        "first_seen": "2026-11-28T18:00:00Z",
        "last_seen": "2026-11-28T18:00:10Z",
        "packet_count": 25,
        "byte_count": 3200,
        "metadata": {"syn_count": 5},
    }


def test_ingest_valid_flow_batch(client: TestClient, db_session: Session) -> None:
    payload = {"flows": [_sample_flow("flow-1"), _sample_flow("flow-2")]}
    response = client.post("/api/v1/flows", json=payload)

    assert response.status_code == 201
    data = response.json()
    assert data["received_count"] == 2
    assert data["accepted_count"] == 2
    assert data["duplicate_count"] == 0
    assert len(data["flow_ids"]) == 2

    count = db_session.scalar(select(func.count(NetworkFlow.id)))
    assert count == 2

    stored = db_session.scalar(
        select(NetworkFlow).where(NetworkFlow.external_flow_id == "flow-1")
    )
    assert stored is not None
    assert stored.protocol == "TCP"
    assert stored.metadata_json == {"syn_count": 5}


def test_ingest_duplicate_flow_ids_are_idempotent(
    client: TestClient, db_session: Session
) -> None:
    first = client.post("/api/v1/flows", json={"flows": [_sample_flow("dup-1")]})
    assert first.status_code == 201

    second = client.post(
        "/api/v1/flows",
        json={"flows": [_sample_flow("dup-1"), _sample_flow("dup-1"), _sample_flow("new-2")]},
    )
    assert second.status_code == 201
    data = second.json()
    assert data["received_count"] == 3
    assert data["accepted_count"] == 1
    assert data["duplicate_count"] == 2

    count = db_session.scalar(select(func.count(NetworkFlow.id)))
    assert count == 2


def test_ingest_invalid_flow_records_rejected(client: TestClient) -> None:
    invalid_ip = _sample_flow("bad-ip")
    invalid_ip["src_ip"] = "999.999.1.1"
    assert client.post("/api/v1/flows", json={"flows": [invalid_ip]}).status_code == 422

    invalid_port = _sample_flow("bad-port")
    invalid_port["dst_port"] = 70000
    assert client.post("/api/v1/flows", json={"flows": [invalid_port]}).status_code == 422

    invalid_times = _sample_flow("bad-time")
    invalid_times["last_seen"] = "2026-11-28T17:00:00Z"
    assert client.post("/api/v1/flows", json={"flows": [invalid_times]}).status_code == 422


def test_ingest_exceeding_batch_limit_rejected(client: TestClient) -> None:
    flows = [_sample_flow(f"flow-{i}") for i in range(51)]
    response = client.post("/api/v1/flows", json={"flows": flows})
    assert response.status_code == 422
