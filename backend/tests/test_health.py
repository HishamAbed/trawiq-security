"""Tests for health and readiness endpoints and production config validation."""

import pytest
from fastapi.testclient import TestClient

from app.api.deps import get_database_session
from app.core.config import Settings
from app.main import create_app


def test_health_ok(client: TestClient) -> None:
    response = client.get("/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "ok"
    assert "service" in data
    assert "version" in data


def test_readiness_ok(client: TestClient) -> None:
    response = client.get("/health/ready")
    assert response.status_code == 200
    assert response.json() == {"status": "ready", "database": "ok"}


def test_readiness_returns_503_when_db_unavailable() -> None:
    class BrokenSession:
        def execute(self, *_args, **_kwargs):
            raise RuntimeError("DB connection failed")

    app = create_app()
    app.dependency_overrides[get_database_session] = lambda: BrokenSession()
    with TestClient(app) as broken_client:
        response = broken_client.get("/health/ready")
    assert response.status_code == 503
    assert response.json()["detail"] == "Database is unavailable."


def test_production_requires_postgresql_database_url() -> None:
    auth = {
        "admin_username": "admin",
        "admin_password": "a-long-production-password-123",
        "session_secret": "s" * 40,
        "ingest_api_key": "k" * 40,
    }
    with pytest.raises(ValueError, match="DATABASE_URL must be set"):
        Settings(app_env="production", database_url=None, **auth)

    with pytest.raises(ValueError, match="supported PostgreSQL dialect"):
        Settings(app_env="production", database_url="sqlite:///./local.db", **auth)


def test_production_requires_strong_authentication_secrets() -> None:
    with pytest.raises(ValueError, match="ADMIN_USERNAME"):
        Settings(app_env="production", database_url="postgresql://user:pass@localhost/db")
