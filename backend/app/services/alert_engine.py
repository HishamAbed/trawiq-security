"""Alert Engine service: qualification, normalization, correlation, and persistence.

## Concurrency Strategy
--------------------------------------------------------------------
The alert correlation path uses a two-layer concurrency strategy:

### Layer 1 — PostgreSQL Transaction-Level Advisory Locks
Before searching for a correlatable alert, the engine acquires a
``pg_advisory_xact_lock`` keyed on a deterministic hash of the correlation
identity ``(flow_key, normalized_attack_type)``.

- The lock is **transaction-scoped**: it is released automatically when the
  transaction commits or rolls back.  No explicit unlock is required.
- Because advisory locks serialize access to the same correlation key,
  two concurrent transactions cannot both see "no existing alert" and both
  insert a duplicate: the second transaction blocks until the first commits,
  then re-queries and finds the alert created by the first.
- The lock does NOT prevent legitimate separate alerts for different flows or
  different attack types (different lock keys → no contention).

``pg_advisory_xact_lock`` blocks until the lock is acquired (no timeout).
Use ``pg_try_advisory_xact_lock`` if a non-blocking path is required in future.

### Layer 2 — Row-level SELECT … FOR UPDATE
After acquiring the advisory lock, the engine queries for an existing alert
using ``SELECT … FOR UPDATE`` (on PostgreSQL/MySQL).  This provides
belt-and-suspenders protection for the **update** path: once a row is found,
the ``FOR UPDATE`` lock prevents another transaction from updating the same
row concurrently, eliminating lost-update races on ``occurrence_count``,
``severity``, ``detection_sources``, ``evidence_summary``, ``first_seen``,
and ``last_seen``.

**Important limitation of FOR UPDATE alone (prior implementation):**
``SELECT … FOR UPDATE`` locks existing rows; it does NOT prevent two concurrent
transactions from both seeing an empty result set and both inserting a new alert.
Advisory locks solve this gap; ``FOR UPDATE`` handles the update-path gap.

### SQLite compatibility
SQLite supports neither advisory locks nor ``SELECT … FOR UPDATE``.
Both features are skipped at runtime when SQLite is detected.
The ``StaticPool`` / single-connection setup in tests serializes all access
within a single process, making these mechanisms unnecessary for unit-test
correctness.

**SQLite tests do NOT prove PostgreSQL advisory lock or concurrency correctness.**
PostgreSQL-specific integration tests require ``TEST_DATABASE_URL`` to be set
(see ``tests/conftest.py`` and ``tests/test_transaction_safety.py``).
"""

import hashlib
from dataclasses import dataclass
from datetime import timezone
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.db.models.alert import Alert
from app.db.models.detection_event import DetectionEvent
from app.schemas.common import AlertStatus, DetectionSource, SeverityLevel

SEVERITY_RANK: dict[str, int] = {
    SeverityLevel.UNKNOWN.value: 0,
    SeverityLevel.LOW.value: 1,
    SeverityLevel.MEDIUM.value: 2,
    SeverityLevel.HIGH.value: 3,
    SeverityLevel.CRITICAL.value: 4,
}

ACTIVE_ALERT_STATUSES = (
    AlertStatus.NEW.value,
    AlertStatus.INVESTIGATING.value,
)


def _dialect_supports_for_update(db: Session) -> bool:
    """Return True when the connected database supports SELECT … FOR UPDATE."""
    try:
        dialect_name: str = db.get_bind().dialect.name  # type: ignore[union-attr]
        return dialect_name in {"postgresql", "mysql", "mariadb", "oracle", "mssql"}
    except Exception:
        return False


def _dialect_is_postgresql(db: Session) -> bool:
    """Return True when the connected database is PostgreSQL."""
    try:
        dialect_name: str = db.get_bind().dialect.name  # type: ignore[union-attr]
        return dialect_name == "postgresql"
    except Exception:
        return False


def _correlation_lock_key(flow_key: str, attack_type: str) -> int:
    """Derive a deterministic 64-bit signed integer advisory lock key.

    The key is derived from ``SHA-256(flow_key + "::" + normalized_attack_type)``
    truncated to 64 bits and mapped into the signed int64 range
    ``[-2^63, 2^63 - 1]`` required by ``pg_advisory_xact_lock``.

    The same inputs always produce the same key; different inputs produce
    different keys with negligible collision probability.
    """
    normalized = f"{flow_key}::{_normalize_attack_type(attack_type)}"
    h = int(hashlib.sha256(normalized.encode()).hexdigest()[:16], 16)
    # Map unsigned 64-bit value into signed int64 range.
    return h - (1 << 63) if h >= (1 << 63) else h


def _acquire_correlation_advisory_lock(
    db: Session, flow_key: str, attack_type: str
) -> None:
    """Acquire a PostgreSQL transaction-level advisory lock for the correlation key.

    The lock is scoped to the current transaction and released automatically
    at commit or rollback.  This serializes concurrent alert creation for the
    same (flow, attack_type) pair, preventing duplicate alert rows.

    On non-PostgreSQL databases (SQLite in tests, MySQL if applicable): this
    function is a documented no-op.  SQLite tests use ``StaticPool`` which
    serializes all access within a single process; they do NOT prove
    PostgreSQL advisory lock correctness.
    """
    if not _dialect_is_postgresql(db):
        return  # SQLite / other: no-op; see docstring for limitations.

    lock_key = _correlation_lock_key(flow_key, attack_type)
    db.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": lock_key})


@dataclass(frozen=True)
class AlertProcessingResult:
    """Outcome of processing a single DetectionEvent through the Alert Engine."""

    generated: bool
    correlated: bool
    alert: Alert | None
    reason: str


def _normalize_attack_type(value: str | None) -> str:
    """Normalize attack type string for conservative comparison."""
    if not value:
        return ""
    return " ".join(value.strip().lower().split())


def _higher_severity(current: str, candidate: str) -> str:
    """Return the higher-ranked severity without downgrading existing severity."""
    current_rank = SEVERITY_RANK.get(current, 0)
    candidate_rank = SEVERITY_RANK.get(candidate, 0)
    return candidate if candidate_rank > current_rank else current


def _ensure_utc(dt):
    """Ensure datetime is timezone-aware UTC (handles naive SQLite datetimes)."""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _default_recommended_action(attack_type: str, source: str) -> str:
    """Return a documented safe fallback recommended action."""
    return (
        f"Investigate the source and destination endpoints for '{attack_type}' "
        f"detected by {source}, review associated flow records, and inspect "
        "relevant host or network logs."
    )


class AlertEngine:
    """Independent service that evaluates DetectionEvents and manages Alerts."""

    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or get_settings()

    def should_generate_alert(self, event: DetectionEvent) -> tuple[bool, str]:
        """Determine whether a detection event qualifies for alert generation."""
        if event.source == DetectionSource.RULES.value:
            if event.is_attack is False:
                return False, "Rule event explicitly marked non-attack."
            if (event.classification_result or "").strip().lower() == "benign":
                return False, "Rule event classified as benign."
            return True, "Rule-based detection qualified."

        if event.source == DetectionSource.ML.value:
            predicted = (event.predicted_class or "").strip().lower()
            classification = (event.classification_result or "").strip().lower()

            if predicted == "benign" or classification == "benign" or event.is_attack is False:
                return False, "ML prediction is benign."

            if event.is_attack is True or classification in {"attack", "confirmed_attack"}:
                return True, "ML event has explicit attack decision."

            if self.settings.ml_require_explicit_decision:
                return (
                    False,
                    "ML event lacks explicit attack decision under current policy.",
                )

            threshold = self.settings.ml_confidence_threshold
            if threshold is not None and event.confidence_score is not None:
                if event.confidence_score >= threshold:
                    return (
                        True,
                        f"ML confidence {event.confidence_score:.4f} >= threshold {threshold:.4f}.",
                    )
                return (
                    False,
                    f"ML confidence {event.confidence_score:.4f} < threshold {threshold:.4f}.",
                )

            return (
                False,
                "ML event has neither explicit decision nor applicable threshold.",
            )

        return False, f"Unsupported detection source: {event.source!r}."

    def _resolve_attack_type(self, event: DetectionEvent) -> str:
        """Select normalized display attack_type from event fields."""
        if event.attack_type and event.attack_type.strip():
            return event.attack_type.strip()
        if event.predicted_class and event.predicted_class.strip():
            return event.predicted_class.strip()
        if event.rule_name and event.rule_name.strip():
            return event.rule_name.strip()
        return "Unspecified Detection"

    def _resolve_severity(self, event: DetectionEvent) -> str:
        """Preserve upstream severity or fall back to 'unknown'."""
        if event.severity and event.severity in SEVERITY_RANK:
            return event.severity
        return SeverityLevel.UNKNOWN.value

    def _resolve_description(self, event: DetectionEvent, attack_type: str) -> str:
        """Build a concise, factual alert description from event evidence."""
        evidence_desc = (event.evidence or {}).get("description")
        if isinstance(evidence_desc, str) and evidence_desc.strip():
            return evidence_desc.strip()

        if event.source == DetectionSource.RULES.value:
            rule_label = event.rule_name or event.rule_id or "unnamed-rule"
            return f"Rule '{rule_label}' matched traffic classified as {attack_type}."

        model_label = event.model_name or "ml-model"
        return f"ML model '{model_label}' detected {attack_type}."

    def _resolve_recommended_action(
        self, event: DetectionEvent, attack_type: str
    ) -> str:
        """Preserve upstream recommended action or return a safe fallback."""
        action = (event.evidence or {}).get("recommended_action")
        if isinstance(action, str) and action.strip():
            return action.strip()
        return _default_recommended_action(attack_type, event.source)

    def _build_event_evidence_entry(self, event: DetectionEvent) -> dict[str, Any]:
        """Create a structured summary entry for a linked detection event."""
        return {
            "detection_event_id": event.id,
            "external_event_id": event.external_event_id,
            "source": event.source,
            "attack_type": event.attack_type,
            "predicted_class": event.predicted_class,
            "severity": event.severity,
            "confidence_score": event.confidence_score,
            "rule_id": event.rule_id,
            "model_name": event.model_name,
            "detected_at": _ensure_utc(event.detected_at).isoformat(),
        }

    def _find_correlatable_alert(
        self,
        db: Session,
        event: DetectionEvent,
        attack_type: str,
    ) -> Alert | None:
        """
        Find an active alert for conservative correlation, with row-level locking.

        Correlation uses an explicit flow identifier when available. For
        packet-derived events without a completed flow record, it falls back
        to the exact source/destination IP, port, and protocol tuple. In both
        cases the alert must be active and the attack type must match.

        **Caller must acquire the advisory lock before calling this method.**
        ``SELECT … FOR UPDATE`` is applied on PostgreSQL/MySQL to prevent
        lost-update races when updating an existing alert row.  It does NOT
        prevent concurrent INSERT of new alerts on its own — that gap is
        closed by the advisory lock in ``process_event``.

        On SQLite (used in tests) the ``FOR UPDATE`` modifier is omitted because
        SQLite does not support it.  The ``StaticPool`` / single-connection
        setup used in tests serializes access sufficiently for unit-test
        correctness.  For production PostgreSQL concurrency tests see the
        ``pg_session`` fixture and ``tests/test_transaction_safety.py``.
        """
        stmt = select(Alert).where(
            Alert.tenant_id == event.tenant_id,
            Alert.status.in_(ACTIVE_ALERT_STATUSES),
        )
        if event.flow_id is not None:
            stmt = stmt.where(Alert.flow_id == event.flow_id)
        elif event.external_flow_id:
            stmt = stmt.where(Alert.external_flow_id == event.external_flow_id)
        elif event.src_ip and event.dst_ip and event.protocol:
            stmt = stmt.where(
                Alert.src_ip == event.src_ip,
                Alert.dst_ip == event.dst_ip,
                Alert.dst_port == event.dst_port,
                Alert.protocol == event.protocol,
            )
            # SYN-flood source ports are commonly ephemeral and vary across
            # attempts, so correlate that rule by source/destination host and
            # destination service rather than one representative source port.
            if event.rule_id != "TCP_SYN_FLOOD":
                stmt = stmt.where(Alert.src_port == event.src_port)
        else:
            return None

        # Apply row-level lock only on dialects that support it.
        if _dialect_supports_for_update(db):
            stmt = stmt.with_for_update(skip_locked=False)

        candidates = db.scalars(stmt.order_by(Alert.id.asc())).all()
        target_attack = _normalize_attack_type(attack_type)

        for candidate in candidates:
            if _normalize_attack_type(candidate.attack_type) == target_attack:
                return candidate

        return None

    def process_event(
        self, db: Session, event: DetectionEvent
    ) -> AlertProcessingResult:
        """Evaluate a persisted DetectionEvent and create or correlate an Alert.

        Concurrency safety:
        - On PostgreSQL: a transaction-level advisory lock is acquired for the
          correlation key ``(flow_key, normalized_attack_type)`` before querying
          for an existing alert.  This serializes concurrent processing of events
          with the same correlation key, preventing duplicate alert creation.
        - On SQLite: the advisory lock call is a no-op; ``StaticPool`` provides
          single-process serialization sufficient for unit tests.
        - ``SELECT … FOR UPDATE`` is applied on the query for an existing alert
          (on PostgreSQL) to prevent lost-update races on alert fields.
        """
        if event.alert_id is not None:
            existing_alert = db.get(Alert, event.alert_id)
            if existing_alert is not None and existing_alert.tenant_id != event.tenant_id:
                existing_alert = None
            return AlertProcessingResult(
                generated=False,
                correlated=False,
                alert=existing_alert,
                reason="Event is already linked to an alert.",
            )

        qualifies, reason = self.should_generate_alert(event)
        if not qualifies:
            return AlertProcessingResult(
                generated=False,
                correlated=False,
                alert=None,
                reason=reason,
            )

        attack_type = self._resolve_attack_type(event)
        severity = self._resolve_severity(event)
        detected_at = _ensure_utc(event.detected_at)
        event_entry = self._build_event_evidence_entry(event)

        # --- Layer 1: Advisory lock (PostgreSQL only) ---
        # Serializes all concurrent transactions processing the same
        # (flow, attack_type) correlation key.  On SQLite: no-op.
        flow_key = (
            str(event.flow_id)
            if event.flow_id is not None
            else (
                event.external_flow_id
                or (
                    (
                        f"packet:{event.tenant_id}:{event.src_ip}:"
                        f"{event.dst_ip}:{event.dst_port}:{event.protocol}"
                        if event.rule_id == "TCP_SYN_FLOOD"
                        else f"packet:{event.tenant_id}:{event.src_ip}:{event.src_port}:"
                        f"{event.dst_ip}:{event.dst_port}:{event.protocol}"
                    )
                    if event.src_ip and event.dst_ip and event.protocol
                    else ""
                )
            )
        )
        if flow_key:
            _acquire_correlation_advisory_lock(db, flow_key, attack_type)

        # --- Layer 2: Query with FOR UPDATE (row-level lock on existing row) ---
        # After the advisory lock is held, any alert inserted by a concurrent
        # transaction (which held the same advisory lock before us) is now
        # visible.  FOR UPDATE protects the update path against lost updates.
        existing = self._find_correlatable_alert(db, event, attack_type)
        if existing is not None:
            # Row is locked (on PostgreSQL via FOR UPDATE) – safe to update
            # without lost-update risk.
            existing.occurrence_count += 1
            existing.severity = _higher_severity(existing.severity, severity)

            sources = list(existing.detection_sources or [])
            if event.source not in sources:
                sources.append(event.source)
            existing.detection_sources = sources

            summary = dict(existing.evidence_summary or {})
            events_list = list(summary.get("events", []))
            events_list.append(event_entry)
            summary["events"] = events_list
            existing.evidence_summary = summary

            existing_first = _ensure_utc(existing.first_seen)
            existing_last = _ensure_utc(existing.last_seen)
            if detected_at < existing_first:
                existing.first_seen = detected_at
            if detected_at > existing_last:
                existing.last_seen = detected_at

            event.alert_id = existing.id
            db.flush()

            return AlertProcessingResult(
                generated=False,
                correlated=True,
                alert=existing,
                reason="Correlated with existing active alert on same flow and attack type.",
            )

        # No existing alert found.  The advisory lock guarantees that no
        # concurrent transaction has inserted a matching alert for this
        # correlation key between the start of our transaction and now
        # (on PostgreSQL).  Creating a new alert is safe.
        alert = Alert(
            tenant_id=event.tenant_id,
            attack_type=attack_type,
            severity=severity,
            status=AlertStatus.NEW.value,
            src_ip=event.src_ip,
            dst_ip=event.dst_ip,
            src_port=event.src_port,
            dst_port=event.dst_port,
            protocol=event.protocol,
            flow_id=event.flow_id,
            external_flow_id=event.external_flow_id,
            description=self._resolve_description(event, attack_type),
            recommended_action=self._resolve_recommended_action(event, attack_type),
            occurrence_count=1,
            detection_sources=[event.source],
            evidence_summary={"events": [event_entry]},
            first_seen=detected_at,
            last_seen=detected_at,
        )
        db.add(alert)
        db.flush()

        event.alert_id = alert.id
        db.flush()

        return AlertProcessingResult(
            generated=True,
            correlated=False,
            alert=alert,
            reason="Created new alert.",
        )
