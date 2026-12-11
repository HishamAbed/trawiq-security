"""Shared pytest fixtures for isolated SQLite and optional PostgreSQL tests."""

from collections.abc import Generator
import os
import sys
from pathlib import Path

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.api.deps import get_alert_engine, get_app_settings, get_database_session
from app.core.config import Settings
from app.db.base import Base
from app.db.models.tenant import Tenant
import app.db.models  # noqa: F401
from app.main import create_app
from app.services.alert_engine import AlertEngine


@pytest.fixture
def test_settings() -> Settings:
    """Provide deterministic test settings."""
    return Settings(
        app_env="test",
        database_url="sqlite+pysqlite:///:memory:",
        admin_username="soc-admin",
        admin_password="test-password-long-enough-123",
        session_secret="test-session-secret-0123456789-abcdefghijklmnopqrstuvwxyz",
        resend_api_key="test-resend-api-key",
        ingest_api_key="test-ingest-key-0123456789-abcdefghijklmnopqrstuvwxyz",
        max_flow_batch_size=50,
        max_detection_batch_size=50,
        default_page_size=20,
        max_page_size=100,
        ml_require_explicit_decision=True,
        ml_confidence_threshold=None,
        log_level="WARNING",
    )


@pytest.fixture
def db_session() -> Generator[Session, None, None]:
    """Provide an isolated in-memory SQLite database session per test."""
    engine = create_engine(
        "sqlite+pysqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    SeedSession = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    seed = SeedSession()
    seed.add(Tenant(id=1, name="Legacy Operator Workspace", slug="legacy-operator"))
    seed.commit()
    seed.close()
    TestingSessionLocal = sessionmaker(
        bind=engine,
        autoflush=False,
        autocommit=False,
        expire_on_commit=False,
    )
    session = TestingSessionLocal()
    try:
        yield session
    finally:
        session.close()
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


@pytest.fixture
def client(
    db_session: Session, test_settings: Settings
) -> Generator[TestClient, None, None]:
    """Provide a FastAPI TestClient wired to the isolated test DB session."""
    app = create_app(test_settings)
    app.dependency_overrides[get_database_session] = lambda: db_session
    app.dependency_overrides[get_app_settings] = lambda: test_settings
    app.dependency_overrides[get_alert_engine] = lambda: AlertEngine(
        settings=test_settings
    )

    with TestClient(app) as test_client:
        login_response = test_client.post(
            "/auth/login",
            json={
                "username": test_settings.admin_username,
                "account_type": "admin",
                "password": test_settings.admin_password,
            },
        )
        assert login_response.status_code == 200
        test_client.headers.update({"X-TRAWIQ-INGEST-KEY": test_settings.ingest_api_key})
        yield test_client

    app.dependency_overrides.clear()


@pytest.fixture
def pg_session() -> Generator[Session, None, None]:
    """Optional PostgreSQL integration session when TEST_DATABASE_URL is set."""
    pg_url = os.getenv("TEST_DATABASE_URL")
    if not pg_url:
        pytest.skip("TEST_DATABASE_URL is not configured.")

    engine = create_engine(pg_url, pool_pre_ping=True)
    Base.metadata.create_all(bind=engine)
    PgSessionLocal = sessionmaker(
        bind=engine,
        autoflush=False,
        autocommit=False,
        expire_on_commit=False,
    )
    session = PgSessionLocal()
    try:
        yield session
    finally:
        session.rollback()
        session.close()
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


@pytest.fixture
def anonymous_client(
    db_session: Session, test_settings: Settings
) -> Generator[TestClient, None, None]:
    """Provide an unauthenticated client for access-control tests."""
    app = create_app(test_settings)
    app.dependency_overrides[get_database_session] = lambda: db_session
    app.dependency_overrides[get_app_settings] = lambda: test_settings
    app.dependency_overrides[get_alert_engine] = lambda: AlertEngine(settings=test_settings)
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()
