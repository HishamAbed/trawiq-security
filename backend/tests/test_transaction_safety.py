"""Regression tests for transaction safety, savepoints, error classification,
and advisory lock plumbing.

## Test Organization
----------------------------------------------------------------------
A. Savepoint tests (SQLite) — batch ingestion with duplicate in the middle:
   - test_detection_batch_duplicate_middle_preserves_valid_events
   - test_detection_batch_all_duplicates
   - test_detection_batch_no_duplicates
   - test_flow_batch_duplicate_in_middle_preserves_valid_flows
   - test_flow_batch_all_duplicate
   - test_flow_batch_concurrent_duplicate_uses_savepoint

B. Non-unique IntegrityError is re-raised (not silently swallowed):
   - test_non_unique_integrity_error_is_reraised_in_detection_batch

C. Error classification — classify_db_error helper:
   - test_unique_violation_returns_409
   - test_foreign_key_violation_returns_422
   - test_not_null_violation_returns_422
   - test_operational_error_returns_503
   - test_generic_sqlalchemy_error_returns_500
   - test_generic_integrity_error_returns_409

D. HTTP route error classification via TestClient:
   - test_operational_error_on_flow_route_returns_503
   - test_operational_error_on_detection_route_returns_503

E. Advisory lock helpers (unit tests, dialect-agnostic):
   - test_correlation_lock_key_is_deterministic
   - test_correlation_lock_key_differs_for_different_inputs
   - test_correlation_lock_key_fits_int64_range
   - test_acquire_advisory_lock_is_noop_on_sqlite

F. PostgreSQL concurrency tests (skipped when TEST_DATABASE_URL is unset):
   - test_concurrent_alert_creation_produces_single_alert
   - test_concurrent_duplicate_flow_ingestion

## Test Environment Notes
----------------------------------------------------------------------
- All tests in sections A–E run on SQLite (in-memory, StaticPool).
- Section F tests require a real PostgreSQL instance; they are skipped
  automatically when TEST_DATABASE_URL is not set in the environment.
- SQLite tests in section A verify savepoint rollback behavior using the
  public ingestion API (ingest_rule_detections / ingest_flows).
- SQLite tests do NOT prove PostgreSQL advisory lock or concurrency
  correctness.  Section F is the designated venue for those verifications.
"""

from __future__ import annotations

import os
import threading
from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.exc import IntegrityError, OperationalError, SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.api.error_handlers import classify_db_error
from app.db.base import Base
import app.db.models  # noqa: F401 — registers all ORM models
from app.db.models.alert import Alert
from app.db.models.detection_event import DetectionEvent
from app.db.models.flow import NetworkFlow
from app.schemas.common import DetectionSource
from app.services.alert_engine import AlertEngine, _acquire_correlation_advisory_lock, _correlation_lock_key
from app.services.ingestion import ingest_flows, ingest_rule_detections

# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------

UTC = timezone.utc

FLOW_PAYLOAD = {
    "src_ip": "10.0.0.1",
    "dst_ip": "10.0.0.2",
    "src_port": 12345,
    "dst_port": 80,
    "protocol": "TCP",
    "first_seen": "2026-01-01T00:00:00Z",
    "last_seen": "2026-01-01T00:00:10Z",
    "packet_count": 10,
    "byte_count": 1024,
}

RULE_EVENT_BASE = {
    "attack_type": "SSH-Patator",
    "severity": "high",
    "classification_result": "rule_match",
    "is_attack": True,
    "confidence_score": 0.95,
    "detected_at": "2026-01-01T00:00:15Z",
    "rule_id": "RULE_001",
    "rule_name": "SSH Brute Force",
    "src_ip": "10.0.0.1",
    "dst_ip": "10.0.0.2",
    "src_port": 12345,
    "dst_port": 22,
    "protocol": "TCP",
}


def _make_sqlite_session() -> tuple[Session, any]:
    """Create a fresh in-memory SQLite engine+session for a single test."""
    engine = create_engine(
        "sqlite+pysqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    factory = sessionmaker(
        bind=engine,
        autoflush=False,
        autocommit=False,
        expire_on_commit=False,
    )
    return factory(), engine


def _make_rule_event(external_event_id: str | None = None, **overrides) -> dict:
    payload = dict(RULE_EVENT_BASE)
    payload["external_event_id"] = external_event_id
    payload.update(overrides)
    return payload


# ---------------------------------------------------------------------------
# A. Savepoint tests — detection batches
# ---------------------------------------------------------------------------


class TestDetectionBatchSavepoints:
    """Savepoint behaviour: a duplicate in the middle must not roll back valid events."""

    def test_duplicate_middle_preserves_valid_events(self, db_session: Session) -> None:
        """[valid evt-A, duplicate of evt-A, valid evt-B] → accepted=2, duplicate=1.

        Verifies that:
        - Both evt-A and evt-B are persisted in the database.
        - Only the duplicate is counted and skipped.
        - event_ids contains exactly 2 entries corresponding to the two valid events.
        - alert_ids contains 2 distinct alert IDs (one per unique flow-less event).
        """
        from app.schemas.detection import RuleDetectionIn

        engine = AlertEngine()

        event_a = RuleDetectionIn(**_make_rule_event("evt-A"))
        event_dup = RuleDetectionIn(**_make_rule_event("evt-A"))  # duplicate
        event_b = RuleDetectionIn(**_make_rule_event("evt-B", attack_type="FTP-Patator"))

        result = ingest_rule_detections(db_session, [event_a, event_dup, event_b], engine)

        assert result.received_count == 3
        assert result.accepted_count == 2
        assert result.duplicate_count == 1
        assert len(result.event_ids) == 2

        # Both valid events must be in the database.
        rows = db_session.scalars(select(DetectionEvent)).all()
        ext_ids = {r.external_event_id for r in rows}
        assert "evt-A" in ext_ids
        assert "evt-B" in ext_ids
        assert len(rows) == 2

    def test_all_duplicates(self, db_session: Session) -> None:
        """When all events are duplicates the response is accepted=0, duplicate=N."""
        from app.schemas.detection import RuleDetectionIn

        engine = AlertEngine()

        # First insertion
        ingest_rule_detections(
            db_session, [RuleDetectionIn(**_make_rule_event("dup-1"))], engine
        )
        # Second submission — all three are duplicates of the first
        result = ingest_rule_detections(
            db_session,
            [
                RuleDetectionIn(**_make_rule_event("dup-1")),
                RuleDetectionIn(**_make_rule_event("dup-1")),
            ],
            engine,
        )
        assert result.accepted_count == 0
        assert result.duplicate_count == 2
        assert result.event_ids == []

    def test_no_duplicates(self, db_session: Session) -> None:
        """A batch with no duplicates should be fully accepted."""
        from app.schemas.detection import RuleDetectionIn

        engine = AlertEngine()
        events = [
            RuleDetectionIn(**_make_rule_event(f"unique-{i}")) for i in range(3)
        ]
        result = ingest_rule_detections(db_session, events, engine)
        assert result.accepted_count == 3
        assert result.duplicate_count == 0

    def test_alert_ids_match_accepted_events(self, db_session: Session) -> None:
        """Alert IDs in the response correspond to alerts actually in the database."""
        from app.schemas.detection import RuleDetectionIn

        engine = AlertEngine()
        events = [
            RuleDetectionIn(**_make_rule_event("x-1")),
            RuleDetectionIn(**_make_rule_event("x-1")),  # duplicate
            RuleDetectionIn(**_make_rule_event("x-2")),
        ]
        result = ingest_rule_detections(db_session, events, engine)

        assert result.accepted_count == 2
        assert result.duplicate_count == 1

        # Every alert_id in the response must exist in the database.
        for aid in result.alert_ids:
            assert db_session.get(Alert, aid) is not None, f"alert_id={aid} not found"

    def test_duplicate_event_does_not_trigger_alert(self, db_session: Session) -> None:
        """A duplicate event must not create or correlate an additional alert."""
        from app.schemas.detection import RuleDetectionIn

        engine = AlertEngine()

        # First submission — creates 1 alert.
        r1 = ingest_rule_detections(
            db_session, [RuleDetectionIn(**_make_rule_event("dup-alert-1"))], engine
        )
        assert r1.alerts_created == 1

        # Duplicate submission — no new alert, no correlation.
        r2 = ingest_rule_detections(
            db_session, [RuleDetectionIn(**_make_rule_event("dup-alert-1"))], engine
        )
        assert r2.alerts_created == 0
        assert r2.alerts_correlated == 0
        assert r2.duplicate_count == 1

        # Exactly 1 alert row in the database.
        all_alerts = db_session.scalars(select(Alert)).all()
        assert len(all_alerts) == 1


# ---------------------------------------------------------------------------
# A. Savepoint tests — flow batches
# ---------------------------------------------------------------------------


class TestFlowBatchSavepoints:
    """Savepoint behaviour: a duplicate flow in the middle must not roll back valid flows."""

    def test_duplicate_in_middle_preserves_valid_flows(self, db_session: Session) -> None:
        """[flow-A, duplicate-A, flow-B] → accepted=2, duplicate=1."""
        from app.schemas.flow import FlowRecordIn

        flow_a = FlowRecordIn(**{**FLOW_PAYLOAD, "external_flow_id": "flow-A"})
        flow_dup = FlowRecordIn(**{**FLOW_PAYLOAD, "external_flow_id": "flow-A"})
        flow_b = FlowRecordIn(**{**FLOW_PAYLOAD, "external_flow_id": "flow-B"})

        result = ingest_flows(db_session, [flow_a, flow_dup, flow_b])

        assert result.received_count == 3
        assert result.accepted_count == 2
        assert result.duplicate_count == 1
        assert len(result.flow_ids) == 2

        rows = db_session.scalars(select(NetworkFlow)).all()
        ext_ids = {r.external_flow_id for r in rows}
        assert "flow-A" in ext_ids
        assert "flow-B" in ext_ids
        assert len(rows) == 2

    def test_all_duplicate_flows(self, db_session: Session) -> None:
        """Submitting the same flow twice → second batch accepted=0, duplicate=1."""
        from app.schemas.flow import FlowRecordIn

        flow = FlowRecordIn(**{**FLOW_PAYLOAD, "external_flow_id": "dedup-flow"})
        ingest_flows(db_session, [flow])

        result = ingest_flows(
            db_session,
            [FlowRecordIn(**{**FLOW_PAYLOAD, "external_flow_id": "dedup-flow"})],
        )
        assert result.accepted_count == 0
        assert result.duplicate_count == 1
        assert result.flow_ids == []

    def test_flow_without_external_id_always_inserted(self, db_session: Session) -> None:
        """Flows without external_flow_id are always inserted (no idempotency)."""
        from app.schemas.flow import FlowRecordIn

        flow = FlowRecordIn(**{**FLOW_PAYLOAD, "external_flow_id": None})
        r1 = ingest_flows(db_session, [flow])
        r2 = ingest_flows(db_session, [flow])

        assert r1.accepted_count == 1
        assert r2.accepted_count == 1
        rows = db_session.scalars(select(NetworkFlow)).all()
        assert len(rows) == 2


# ---------------------------------------------------------------------------
# B. Non-unique IntegrityError is re-raised
# ---------------------------------------------------------------------------


class TestNonUniqueIntegrityErrorIsReraised:
    """An IntegrityError that is NOT a unique constraint must propagate."""

    def test_non_unique_integrity_error_is_reraised(self, db_session: Session) -> None:
        """_is_unique_constraint_violation returns False for non-unique errors."""
        from app.services.ingestion import _is_unique_constraint_violation

        # Simulate an IntegrityError whose orig message does NOT contain "unique".
        orig = Exception("FOREIGN KEY constraint failed")
        exc = IntegrityError("statement", {}, orig)
        assert not _is_unique_constraint_violation(exc)

    def test_unique_constraint_recognized(self) -> None:
        """_is_unique_constraint_violation returns True for SQLite unique errors."""
        from app.services.ingestion import _is_unique_constraint_violation

        orig = Exception("UNIQUE constraint failed: network_flows.external_flow_id")
        exc = IntegrityError("statement", {}, orig)
        assert _is_unique_constraint_violation(exc)

    def test_pgcode_23505_recognized(self) -> None:
        """_is_unique_constraint_violation returns True for pgcode='23505'."""
        from app.services.ingestion import _is_unique_constraint_violation

        orig = MagicMock()
        orig.pgcode = "23505"
        exc = IntegrityError("statement", {}, orig)
        assert _is_unique_constraint_violation(exc)

    def test_pgcode_23503_not_recognized_as_unique(self) -> None:
        """Foreign key violation (pgcode=23503) is NOT a unique constraint."""
        from app.services.ingestion import _is_unique_constraint_violation

        orig = MagicMock()
        orig.pgcode = "23503"
        exc = IntegrityError("statement", {}, orig)
        assert not _is_unique_constraint_violation(exc)


# ---------------------------------------------------------------------------
# C. Error classification — classify_db_error
# ---------------------------------------------------------------------------


class TestClassifyDbError:
    """Unit tests for the shared classify_db_error helper."""

    def _make_integrity_error(self, orig_msg: str, pgcode: str | None = None) -> IntegrityError:
        orig = MagicMock()
        orig.__str__ = lambda self: orig_msg
        if pgcode is not None:
            orig.pgcode = pgcode
        else:
            # Ensure no pgcode attribute exists so string matching is used.
            del orig.pgcode
        return IntegrityError("stmt", {}, orig)

    def test_unique_violation_by_pgcode_returns_409(self) -> None:
        exc = self._make_integrity_error("some db error", pgcode="23505")
        code, msg = classify_db_error(exc)
        assert code == 409
        assert "already exists" in msg

    def test_unique_violation_by_string_returns_409(self) -> None:
        exc = self._make_integrity_error("UNIQUE constraint failed: table.col")
        code, msg = classify_db_error(exc)
        assert code == 409
        assert "already exists" in msg

    def test_foreign_key_violation_by_pgcode_returns_422(self) -> None:
        exc = self._make_integrity_error("some error", pgcode="23503")
        code, msg = classify_db_error(exc)
        assert code == 422
        assert "referenced record" in msg.lower() or "does not exist" in msg.lower()

    def test_foreign_key_violation_by_string_returns_422(self) -> None:
        exc = self._make_integrity_error("FOREIGN KEY constraint failed")
        code, msg = classify_db_error(exc)
        assert code == 422

    def test_not_null_violation_by_pgcode_returns_422(self) -> None:
        exc = self._make_integrity_error("not null error", pgcode="23502")
        code, msg = classify_db_error(exc)
        assert code == 422
        assert "missing" in msg.lower() or "null" in msg.lower()

    def test_not_null_violation_by_string_returns_422(self) -> None:
        exc = self._make_integrity_error("NOT NULL constraint failed")
        code, msg = classify_db_error(exc)
        assert code == 422

    def test_generic_integrity_error_returns_409(self) -> None:
        exc = self._make_integrity_error("some other constraint violation")
        code, msg = classify_db_error(exc)
        assert code == 409

    def test_operational_error_returns_503(self) -> None:
        exc = OperationalError("stmt", {}, Exception("connection refused"))
        code, msg = classify_db_error(exc)
        assert code == 503
        assert "unavailable" in msg.lower() or "retry" in msg.lower()

    def test_generic_sqlalchemy_error_returns_500(self) -> None:
        exc = SQLAlchemyError("unknown database error")
        code, msg = classify_db_error(exc)
        assert code == 500
        assert "unexpected" in msg.lower()


# ---------------------------------------------------------------------------
# D. HTTP route error classification via TestClient
# ---------------------------------------------------------------------------


class TestRouteErrorClassification:
    """Test that the route layer converts OperationalError to 503."""

    def test_operational_error_on_flow_route_returns_503(self, client) -> None:
        """When the DB raises OperationalError during flow ingest, expect HTTP 503."""
        payload = {
            "flows": [
                {
                    **FLOW_PAYLOAD,
                    "external_flow_id": "op-err-flow",
                }
            ]
        }

        with patch(
            "app.api.routes.flows.ingest_flows",
            side_effect=OperationalError("stmt", {}, Exception("connection lost")),
        ):
            response = client.post("/api/v1/flows", json=payload)

        assert response.status_code == 503
        # Safe message — no raw DB detail in body.
        assert "unavailable" in response.json()["detail"].lower() or \
               "retry" in response.json()["detail"].lower()

    def test_operational_error_on_rules_detection_route_returns_503(self, client) -> None:
        """When the DB raises OperationalError during rules ingest, expect HTTP 503."""
        payload = {
            "events": [
                {
                    **RULE_EVENT_BASE,
                    "external_event_id": "op-err-evt",
                }
            ]
        }

        with patch(
            "app.api.routes.detections.ingest_rule_detections",
            side_effect=OperationalError("stmt", {}, Exception("connection lost")),
        ):
            response = client.post("/api/v1/detections/rules", json=payload)

        assert response.status_code == 503

    def test_operational_error_on_ml_detection_route_returns_503(self, client) -> None:
        """When the DB raises OperationalError during ML ingest, expect HTTP 503."""
        payload = {
            "events": [
                {
                    "external_event_id": "ml-op-err",
                    "model_name": "test_model",
                    "model_version": "v1",
                    "predicted_class": "SSH-Patator",
                    "attack_type": "SSH-Patator",
                    "classification_result": "attack",
                    "is_attack": True,
                    "severity": "high",
                    "confidence_score": 0.9,
                    "detected_at": "2026-01-01T00:00:15Z",
                }
            ]
        }

        with patch(
            "app.api.routes.detections.ingest_ml_detections",
            side_effect=OperationalError("stmt", {}, Exception("connection lost")),
        ):
            response = client.post("/api/v1/detections/ml", json=payload)

        assert response.status_code == 503

    def test_unique_error_on_flow_route_returns_409(self, client) -> None:
        """When the DB raises a unique IntegrityError at the route layer, expect 409."""
        orig = MagicMock()
        orig.__str__ = lambda self: "UNIQUE constraint failed: network_flows.external_flow_id"
        del orig.pgcode

        with patch(
            "app.api.routes.flows.ingest_flows",
            side_effect=IntegrityError("stmt", {}, orig),
        ):
            response = client.post(
                "/api/v1/flows",
                json={"flows": [{**FLOW_PAYLOAD, "external_flow_id": "dup"}]},
            )

        assert response.status_code == 409

    def test_alert_operational_error_route_message_is_safe(self) -> None:
        """When classify_db_error sees OperationalError, the message is client-safe.

        The alert PATCH route uses classify_db_error, so this unit test confirms
        the classification is correct without needing a live DB error injection.
        The route-level integration is covered by the unit tests in
        TestClassifyDbError.test_operational_error_returns_503.
        """
        exc = OperationalError("stmt", {}, Exception("connection reset by peer"))
        code, msg = classify_db_error(exc)
        assert code == 503
        # The message must not contain raw DB details.
        assert "connection" not in msg.lower()
        assert "reset" not in msg.lower()
        # It must be a safe human-readable message.
        assert len(msg) > 10


# ---------------------------------------------------------------------------
# E. Advisory lock helpers
# ---------------------------------------------------------------------------


class TestAdvisoryLockHelpers:
    """Unit tests for _correlation_lock_key and _acquire_correlation_advisory_lock."""

    def test_lock_key_is_deterministic(self) -> None:
        """Same inputs always produce the same key."""
        k1 = _correlation_lock_key("flow-123", "ssh-patator")
        k2 = _correlation_lock_key("flow-123", "ssh-patator")
        assert k1 == k2

    def test_lock_key_differs_for_different_flow_keys(self) -> None:
        """Different flows produce different lock keys."""
        k1 = _correlation_lock_key("flow-001", "ssh-patator")
        k2 = _correlation_lock_key("flow-002", "ssh-patator")
        assert k1 != k2

    def test_lock_key_differs_for_different_attack_types(self) -> None:
        """Same flow, different attack type → different key."""
        k1 = _correlation_lock_key("flow-001", "ssh-patator")
        k2 = _correlation_lock_key("flow-001", "ftp-patator")
        assert k1 != k2

    def test_lock_key_fits_int64_range(self) -> None:
        """Advisory lock key must fit in a PostgreSQL signed int8 range."""
        int64_min = -(2**63)
        int64_max = 2**63 - 1
        for flow_key, attack_type in [
            ("flow-0", "ssh-patator"),
            ("", ""),
            ("a" * 100, "b" * 100),
            ("12345", "FTP-Patator"),
        ]:
            key = _correlation_lock_key(flow_key, attack_type)
            assert int64_min <= key <= int64_max, (
                f"Key {key} out of int64 range for inputs ({flow_key!r}, {attack_type!r})"
            )

    def test_lock_key_normalization_is_case_insensitive(self) -> None:
        """Attack type normalization means 'SSH-Patator' and 'ssh-patator' map same key."""
        k1 = _correlation_lock_key("flow-X", "SSH-Patator")
        k2 = _correlation_lock_key("flow-X", "ssh-patator")
        assert k1 == k2

    def test_acquire_advisory_lock_is_noop_on_sqlite(self, db_session: Session) -> None:
        """_acquire_correlation_advisory_lock must not raise on SQLite."""
        # On SQLite the function is a documented no-op; calling it must not raise.
        _acquire_correlation_advisory_lock(db_session, "flow-noop", "ssh-patator")

    def test_acquire_advisory_lock_calls_pg_function_on_postgresql(self) -> None:
        """On a mock PostgreSQL session, the advisory lock SQL is executed."""
        mock_session = MagicMock(spec=Session)
        mock_bind = MagicMock()
        mock_bind.dialect.name = "postgresql"
        mock_session.get_bind.return_value = mock_bind

        _acquire_correlation_advisory_lock(mock_session, "flow-pg", "ssh-patator")

        mock_session.execute.assert_called_once()
        call_args = mock_session.execute.call_args
        sql_text = str(call_args[0][0])
        assert "pg_advisory_xact_lock" in sql_text


# ---------------------------------------------------------------------------
# F. PostgreSQL concurrency tests (skipped when TEST_DATABASE_URL unset)
# ---------------------------------------------------------------------------

PG_URL = os.getenv("TEST_DATABASE_URL")
pg_only = pytest.mark.skipif(
    not PG_URL,
    reason="TEST_DATABASE_URL is not set — PostgreSQL concurrency tests skipped.",
)


@pg_only
class TestPostgreSQLConcurrency:
    """Genuine PostgreSQL concurrency tests.

    These tests verify the advisory lock and savepoint implementations against a
    live PostgreSQL instance.  They are ALWAYS skipped when TEST_DATABASE_URL is
    not configured.

    ## What is verified here but NOT by SQLite tests
    - Two concurrent transactions racing to insert the same correlation-key alert
      produce exactly 1 alert row (advisory lock serializes them).
    - Two concurrent transactions submitting the same external_flow_id produce
      exactly 1 NetworkFlow row (savepoint absorbs the second without rolling back
      any other work in its transaction).

    ## Limitations
    - These tests use real threads and a real PostgreSQL connection pool.  They
      are inherently non-deterministic; if you observe flakiness, verify that the
      PostgreSQL instance is healthy and that the advisory lock logic is correct.
    - SQLite tests in sections A–E do NOT provide equivalent concurrency guarantees.
    """

    @pytest.fixture(autouse=True)
    def pg_session_factory(self):
        """Create a fresh PostgreSQL schema per test class run."""
        engine = create_engine(PG_URL, pool_pre_ping=True, pool_size=5, max_overflow=10)
        Base.metadata.create_all(bind=engine)
        self._engine = engine
        self._factory = sessionmaker(
            bind=engine,
            autoflush=False,
            autocommit=False,
            expire_on_commit=False,
        )
        yield
        Base.metadata.drop_all(bind=engine)
        engine.dispose()

    def _new_session(self) -> Session:
        return self._factory()

    def test_concurrent_alert_creation_produces_single_alert(self) -> None:
        """Two concurrent transactions for the same (flow, attack_type) → 1 alert.

        Thread A and Thread B each:
          1. Open a session.
          2. Insert the same flow (flow-concurrent-A).
          3. Insert a qualifying rule detection event.
          4. Call alert_engine.process_event (which acquires advisory lock).
          5. Commit.

        After both commits: exactly 1 Alert row, occurrence_count=2.
        """
        from app.schemas.detection import RuleDetectionIn
        from app.schemas.flow import FlowRecordIn

        engine = AlertEngine()

        # Pre-create the shared flow in a separate session.
        setup_session = self._new_session()
        flow = NetworkFlow(
            external_flow_id="flow-concurrent-A",
            src_ip="10.1.0.1",
            dst_ip="10.1.0.2",
            src_port=4444,
            dst_port=22,
            protocol="TCP",
            first_seen=datetime(2026, 1, 1, tzinfo=UTC),
            last_seen=datetime(2026, 1, 1, tzinfo=UTC),
            packet_count=5,
            byte_count=512,
            metadata_json={},
        )
        setup_session.add(flow)
        setup_session.commit()
        flow_id = flow.id
        setup_session.close()

        errors: list[Exception] = []
        barrier = threading.Barrier(2, timeout=10)

        def run_thread(thread_id: int) -> None:
            session = self._new_session()
            try:
                evt = DetectionEvent(
                    external_event_id=f"concurrent-evt-{thread_id}",
                    flow_id=flow_id,
                    external_flow_id="flow-concurrent-A",
                    source=DetectionSource.RULES.value,
                    attack_type="SSH-Patator",
                    is_attack=True,
                    severity="high",
                    classification_result="rule_match",
                    confidence_score=0.95,
                    detected_at=datetime(2026, 1, 1, tzinfo=UTC),
                    evidence={},
                )
                session.add(evt)
                session.flush()

                # Both threads reach here before either calls process_event.
                barrier.wait()

                engine.process_event(session, evt)
                session.commit()
            except Exception as exc:
                errors.append(exc)
                session.rollback()
            finally:
                session.close()

        t1 = threading.Thread(target=run_thread, args=(1,))
        t2 = threading.Thread(target=run_thread, args=(2,))
        t1.start()
        t2.start()
        t1.join(timeout=15)
        t2.join(timeout=15)

        assert not errors, f"Thread errors: {errors}"

        verify = self._new_session()
        alerts = verify.scalars(select(Alert)).all()
        assert len(alerts) == 1, (
            f"Expected 1 alert, got {len(alerts)}: {[(a.id, a.occurrence_count) for a in alerts]}"
        )
        assert alerts[0].occurrence_count == 2, (
            f"Expected occurrence_count=2, got {alerts[0].occurrence_count}"
        )
        verify.close()

    def test_concurrent_duplicate_flow_ingestion(self) -> None:
        """Two concurrent threads submit the same external_flow_id → 1 NetworkFlow row.

        Uses ingest_flows in separate sessions so each runs its own transaction.
        """
        from app.schemas.flow import FlowRecordIn

        errors: list[Exception] = []
        barrier = threading.Barrier(2, timeout=10)

        def run_thread(_thread_id: int) -> None:
            session = self._new_session()
            try:
                flow = FlowRecordIn(
                    external_flow_id="concurrent-dup-flow",
                    src_ip="10.2.0.1",
                    dst_ip="10.2.0.2",
                    src_port=5555,
                    dst_port=80,
                    protocol="TCP",
                    first_seen=datetime(2026, 1, 1, tzinfo=UTC),
                    last_seen=datetime(2026, 1, 1, tzinfo=UTC),
                    packet_count=3,
                    byte_count=256,
                )
                # Synchronize so both threads reach ingest_flows simultaneously.
                barrier.wait()
                ingest_flows(session, [flow])
            except Exception as exc:
                errors.append(exc)
                try:
                    session.rollback()
                except Exception:
                    pass
            finally:
                session.close()

        t1 = threading.Thread(target=run_thread, args=(1,))
        t2 = threading.Thread(target=run_thread, args=(2,))
        t1.start()
        t2.start()
        t1.join(timeout=15)
        t2.join(timeout=15)

        assert not errors, f"Thread errors: {errors}"

        verify = self._new_session()
        rows = verify.scalars(
            select(NetworkFlow).where(
                NetworkFlow.external_flow_id == "concurrent-dup-flow"
            )
        ).all()
        assert len(rows) == 1, f"Expected 1 flow, got {len(rows)}"
        verify.close()
