"""Ingestion services for network flows and detection events.

## Idempotency Contract
--------------------------------------------------------------------
Flow ingestion
- If ``external_flow_id`` is provided: the record is deduplicated on that
  identifier.  A repeat request with the same ``external_flow_id`` is counted
  as a duplicate and skipped; no second row is created.
- If ``external_flow_id`` is **absent**: idempotency cannot be guaranteed.
  Each request without an identifier creates a new row.  Upstream components
  should supply a stable identifier whenever possible.  This requirement is
  documented in ``docs/API_CONTRACTS.md`` as an open integration contract.
- Database-level ``UNIQUE`` constraint on ``external_flow_id`` provides a
  safety net against concurrent duplicate submissions.  IntegrityErrors are
  caught **per-record via savepoints** so that one duplicate does not abort
  the whole batch.

Detection event ingestion
- If ``external_event_id`` is provided: deduplicated on that identifier.
- If absent: idempotency is not guaranteed (same contract as flows above).
- A duplicate event does not create a second detection row, does not trigger the
  Alert Engine again, and does not create or correlate an additional alert.

## Savepoint (per-event) Transaction Strategy
--------------------------------------------------------------------
``_ingest_detections()`` and ``ingest_flows()`` process each record inside a
SQLAlchemy nested transaction (``Session.begin_nested()``), which maps to a
database SAVEPOINT.

- On **duplicate** (``IntegrityError`` whose underlying cause is a unique
  constraint violation): only the SAVEPOINT for that record is rolled back.
  All previously accepted records in the same outer transaction are unaffected.
- On **unrelated** ``IntegrityError`` (FK violation, NOT NULL, etc.): the
  error is re-raised so the outer transaction handler can decide how to respond.
- ``FlowReferenceError`` for one detection event propagates out and rolls back
  the whole batch (the caller is responsible for the HTTP 422 response).
- A single ``db.commit()`` is issued after all records are processed.

SQLite supports SAVEPOINTs natively; PostgreSQL supports them natively.
This strategy is safe on both backends.

## Flow Reference Validation Policy
--------------------------------------------------------------------
When a detection event supplies *both* ``flow_id`` (internal DB id) and
``external_flow_id``, the backend checks three cases:

1. The referenced flow has an ``external_flow_id`` that **matches** the
   supplied value → accepted.
2. The referenced flow has an ``external_flow_id`` that **differs** from the
   supplied value → rejected with 422 (identifier mismatch).
3. The referenced flow has **no** ``external_flow_id`` stored (NULL) → the
   relationship **cannot be verified** → rejected with 422 (unverifiable).

This prevents silently accepting an unverifiable identifier pair.
"""

from dataclasses import dataclass
import logging
from typing import Any

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.db.models.detection_event import DetectionEvent
from app.db.models.flow import NetworkFlow
from app.schemas.common import DetectionSource
from app.schemas.detection import (
    DetectionIngestionResponse,
    MLDetectionIn,
    RuleDetectionIn,
)
from app.schemas.flow import FlowIngestionResponse, FlowRecordIn
from app.services.alert_engine import AlertEngine

logger = logging.getLogger("trawiq.backend.ingestion")


def _is_unique_constraint_violation(exc: IntegrityError) -> bool:
    """Return True when the IntegrityError is caused by a unique constraint.

    Detection strategy (in priority order):
    1. PostgreSQL / psycopg3: ``exc.orig.pgcode == '23505'``
    2. SQLite: ``"UNIQUE constraint failed"`` in the error message.
    3. Generic fallback: case-insensitive ``"unique"`` in the error string.

    Any other IntegrityError (FK violation, NOT NULL, etc.) returns False and
    must be re-raised by the caller.
    """
    pgcode = getattr(getattr(exc, "orig", None), "pgcode", None)
    if pgcode is not None:
        return pgcode == "23505"
    orig_lower = str(getattr(exc, "orig", "")).lower()
    return "unique" in orig_lower



class FlowReferenceError(ValueError):
    """Raised when a detection references a non-existent or unverifiable network flow."""


class DuplicateIngestionError(ValueError):
    """Raised when a concurrent duplicate write creates an integrity conflict."""


@dataclass(frozen=True)
class ResolvedFlowContext:
    """Resolved flow ID and fallback 5-tuple attributes."""

    flow_id: int | None
    external_flow_id: str | None
    flow: NetworkFlow | None


def ingest_flows(
    db: Session,
    flow_records: list[FlowRecordIn],
    tenant_id: int = 1,
) -> FlowIngestionResponse:
    """Validate and persist a batch of normalized network flows idempotently.

    Idempotency:
    - Records with an ``external_flow_id`` are deduplicated against the database
      and within the batch.  Duplicates are counted and skipped.
    - Records without an ``external_flow_id`` are always inserted (no
      deduplication is possible without a stable identifier).
    - If a concurrent request causes an IntegrityError on ``external_flow_id``,
      the conflicting record is skipped via per-record SAVEPOINT rollback; all
      other records in the batch are unaffected.

    Transaction safety:
    - Each flow record is inserted inside a nested transaction (SAVEPOINT).
    - A unique constraint violation on ``external_flow_id`` rolls back only
      that SAVEPOINT and increments ``duplicate_count``.
    - Any other IntegrityError (FK, NOT NULL) is re-raised to the caller.
    - A single ``db.commit()`` is issued after all records are processed.
    """
    ext_ids = {
        record.external_flow_id
        for record in flow_records
        if record.external_flow_id is not None
    }
    existing_ext_ids: set[str] = set()
    if ext_ids:
        rows = db.scalars(
            select(NetworkFlow.external_flow_id).where(
                NetworkFlow.tenant_id == tenant_id,
                NetworkFlow.external_flow_id.in_(ext_ids)
            )
        ).all()
        existing_ext_ids = {row for row in rows if row is not None}

    seen_in_batch: set[str] = set()
    new_flows: list[NetworkFlow] = []
    duplicate_count = 0

    for record in flow_records:
        ext_id = record.external_flow_id
        if ext_id is not None:
            if ext_id in existing_ext_ids or ext_id in seen_in_batch:
                duplicate_count += 1
                continue
            seen_in_batch.add(ext_id)

        orm_flow = NetworkFlow(
            tenant_id=tenant_id,
            external_flow_id=ext_id,
            src_ip=record.src_ip,
            dst_ip=record.dst_ip,
            src_port=record.src_port,
            dst_port=record.dst_port,
            protocol=record.protocol,
            first_seen=record.first_seen,
            last_seen=record.last_seen,
            packet_count=record.packet_count,
            byte_count=record.byte_count,
            metadata_json=dict(record.metadata),
        )

        sp = db.begin_nested()
        try:
            db.add(orm_flow)
            db.flush()
            sp.commit()  # RELEASE SAVEPOINT — this record is accepted
            new_flows.append(orm_flow)
        except IntegrityError as exc:
            sp.rollback()  # ROLLBACK TO SAVEPOINT — only this record is undone
            if _is_unique_constraint_violation(exc):
                logger.warning(
                    "Concurrent duplicate flow external_flow_id=%r; "
                    "treating as duplicate.",
                    ext_id,
                )
                duplicate_count += 1
            else:
                # Non-unique IntegrityError (FK, NOT NULL, etc.) — re-raise
                raise

    db.commit()

    return FlowIngestionResponse(
        received_count=len(flow_records),
        accepted_count=len(new_flows),
        duplicate_count=duplicate_count,
        flow_ids=[flow.id for flow in new_flows],
    )


def _resolve_flow_reference(
    db: Session,
    flow_id: int | None,
    external_flow_id: str | None,
    tenant_id: int = 1,
) -> ResolvedFlowContext:
    """Resolve and validate flow references against persisted NetworkFlows.

    Validation policy when both ``flow_id`` and ``external_flow_id`` are
    supplied:
    - **Match**: the stored flow's ``external_flow_id`` equals the supplied
      value → accepted.
    - **Mismatch**: the stored flow's ``external_flow_id`` differs from the
      supplied value → rejected (FlowReferenceError).
    - **Unverifiable**: the stored flow has no ``external_flow_id`` (NULL) →
      rejected (FlowReferenceError).  The relationship cannot be established
      without a verifiable identifier on the stored flow.
    """
    if flow_id is not None:
        flow = db.get(NetworkFlow, flow_id)
        if flow is None or flow.tenant_id != tenant_id:
            raise FlowReferenceError(
                f"Referenced flow_id={flow_id} does not exist."
            )

        if external_flow_id is not None:
            if flow.external_flow_id is None:
                # Cannot verify: stored flow has no external identifier.
                raise FlowReferenceError(
                    f"flow_id={flow_id} exists but has no external_flow_id stored; "
                    f"the supplied external_flow_id={external_flow_id!r} cannot be "
                    "verified.  Omit external_flow_id or supply the internal "
                    "flow_id only."
                )
            if flow.external_flow_id != external_flow_id:
                raise FlowReferenceError(
                    f"flow_id={flow_id} has external_flow_id="
                    f"{flow.external_flow_id!r} which does not match the "
                    f"supplied external_flow_id={external_flow_id!r}."
                )

        return ResolvedFlowContext(
            flow_id=flow.id,
            external_flow_id=external_flow_id or flow.external_flow_id,
            flow=flow,
        )

    if external_flow_id is not None:
        flow = db.scalar(
            select(NetworkFlow).where(
                NetworkFlow.tenant_id == tenant_id,
                NetworkFlow.external_flow_id == external_flow_id
            )
        )
        if flow is None:
            raise FlowReferenceError(
                f"Referenced external_flow_id={external_flow_id!r} does not exist."
            )
        return ResolvedFlowContext(
            flow_id=flow.id,
            external_flow_id=flow.external_flow_id,
            flow=flow,
        )

    return ResolvedFlowContext(flow_id=None, external_flow_id=None, flow=None)


def _build_evidence_payload(
    raw_evidence: dict[str, Any],
    description: str | None,
    recommended_action: str | None,
) -> dict[str, Any]:
    """Preserve incoming evidence along with optional description/action."""
    evidence = dict(raw_evidence)
    if description:
        evidence.setdefault("description", description)
    if recommended_action:
        evidence.setdefault("recommended_action", recommended_action)
    return evidence


def _ingest_detections(
    db: Session,
    source: DetectionSource,
    events: list[RuleDetectionIn] | list[MLDetectionIn],
    alert_engine: AlertEngine,
    tenant_id: int = 1,
) -> DetectionIngestionResponse:
    """Shared transactional ingestion pipeline for Rules and ML detection events.

    Transaction safety:
    - Each event is inserted inside a nested transaction (SAVEPOINT) so that
      an IntegrityError caused by a duplicate ``external_event_id`` rolls back
      only that SAVEPOINT.  All previously accepted events in the outer
      transaction remain intact.
    - The Alert Engine call for each event is included inside the same
      SAVEPOINT, so a duplicate event never triggers alert creation either.
    - Non-unique IntegrityErrors (FK, NOT NULL) are re-raised; the outer
      transaction handles the error.
    - A FlowReferenceError for one event propagates out and rolls back the
      whole batch (the caller is responsible for the HTTP 422 response).
    - A single ``db.commit()`` is issued once all events are processed.

    Duplicate classification:
    - An event is classified as a duplicate ONLY when the failing constraint is
      the ``external_event_id`` uniqueness constraint.
    - Any other IntegrityError is re-raised so it is not silently swallowed.
    """
    ext_event_ids = {
        ev.external_event_id
        for ev in events
        if ev.external_event_id is not None
    }
    existing_event_ids: set[str] = set()
    if ext_event_ids:
        rows = db.scalars(
            select(DetectionEvent.external_event_id).where(
                DetectionEvent.tenant_id == tenant_id,
                DetectionEvent.external_event_id.in_(ext_event_ids)
            )
        ).all()
        existing_event_ids = {row for row in rows if row is not None}

    seen_in_batch: set[str] = set()
    accepted_events: list[DetectionEvent] = []
    duplicate_count = 0
    alerts_created = 0
    alerts_correlated = 0
    events_without_alert = 0
    alert_ids: list[int] = []

    for item in events:
        if item.external_event_id is not None:
            if (
                item.external_event_id in existing_event_ids
                or item.external_event_id in seen_in_batch
            ):
                duplicate_count += 1
                continue
            seen_in_batch.add(item.external_event_id)

        # FlowReferenceError propagates to the caller which will rollback + 422.
        flow_ctx = _resolve_flow_reference(
            db, item.flow_id, item.external_flow_id, tenant_id
        )
        flow = flow_ctx.flow

        evidence = _build_evidence_payload(
            item.evidence, item.description, item.recommended_action
        )

        if isinstance(item, RuleDetectionIn):
            orm_event = DetectionEvent(
                tenant_id=tenant_id,
                external_event_id=item.external_event_id,
                flow_id=flow_ctx.flow_id,
                external_flow_id=flow_ctx.external_flow_id,
                source=DetectionSource.RULES.value,
                attack_type=item.attack_type,
                predicted_class=None,
                classification_result=item.classification_result,
                is_attack=item.is_attack,
                severity=item.severity.value,
                confidence_score=item.confidence_score,
                rule_id=item.rule_id,
                rule_name=item.rule_name,
                model_name=None,
                model_version=None,
                src_ip=item.src_ip or (flow.src_ip if flow else None),
                dst_ip=item.dst_ip or (flow.dst_ip if flow else None),
                src_port=item.src_port if item.src_port is not None else (flow.src_port if flow else None),
                dst_port=item.dst_port if item.dst_port is not None else (flow.dst_port if flow else None),
                protocol=item.protocol or (flow.protocol if flow else None),
                detected_at=item.detected_at,
                evidence=evidence,
            )
        else:
            orm_event = DetectionEvent(
                tenant_id=tenant_id,
                external_event_id=item.external_event_id,
                flow_id=flow_ctx.flow_id,
                external_flow_id=flow_ctx.external_flow_id,
                source=DetectionSource.ML.value,
                attack_type=item.attack_type,
                predicted_class=item.predicted_class,
                classification_result=item.classification_result,
                is_attack=item.is_attack,
                severity=item.severity.value if item.severity else None,
                confidence_score=item.confidence_score,
                rule_id=None,
                rule_name=None,
                model_name=item.model_name,
                model_version=item.model_version,
                src_ip=item.src_ip or (flow.src_ip if flow else None),
                dst_ip=item.dst_ip or (flow.dst_ip if flow else None),
                src_port=item.src_port if item.src_port is not None else (flow.src_port if flow else None),
                dst_port=item.dst_port if item.dst_port is not None else (flow.dst_port if flow else None),
                protocol=item.protocol or (flow.protocol if flow else None),
                detected_at=item.detected_at,
                evidence=evidence,
            )

        # --- Per-event savepoint ---
        # Both the INSERT and the Alert Engine call are wrapped in the same
        # SAVEPOINT so that a duplicate constraint violation on
        # external_event_id rolls back the alert creation too.
        sp = db.begin_nested()
        try:
            db.add(orm_event)
            db.flush()

            # Alert Engine must be inside the same savepoint so that a
            # rollback on duplicate undoes any alert side-effects atomically.
            result = alert_engine.process_event(db, orm_event)
            sp.commit()  # RELEASE SAVEPOINT — this event is accepted
        except IntegrityError as exc:
            sp.rollback()  # ROLLBACK TO SAVEPOINT — only this event is undone
            if _is_unique_constraint_violation(exc):
                logger.warning(
                    "Duplicate external_event_id %r – skipping event.",
                    item.external_event_id,
                )
                duplicate_count += 1
                continue
            # Non-unique IntegrityError — re-raise; caller handles HTTP error.
            raise

        accepted_events.append(orm_event)

        if result.generated and result.alert is not None:
            alerts_created += 1
            if result.alert.id not in alert_ids:
                alert_ids.append(result.alert.id)
        elif result.correlated and result.alert is not None:
            alerts_correlated += 1
            if result.alert.id not in alert_ids:
                alert_ids.append(result.alert.id)
        else:
            events_without_alert += 1

    db.commit()

    return DetectionIngestionResponse(
        source=source,
        received_count=len(events),
        accepted_count=len(accepted_events),
        duplicate_count=duplicate_count,
        alerts_created=alerts_created,
        alerts_correlated=alerts_correlated,
        events_without_alert=events_without_alert,
        event_ids=[ev.id for ev in accepted_events],
        alert_ids=alert_ids,
    )


def ingest_rule_detections(
    db: Session,
    events: list[RuleDetectionIn],
    alert_engine: AlertEngine,
    tenant_id: int = 1,
) -> DetectionIngestionResponse:
    """Ingest a batch of Rules Detection events."""
    return _ingest_detections(db, DetectionSource.RULES, events, alert_engine, tenant_id)


def ingest_ml_detections(
    db: Session,
    events: list[MLDetectionIn],
    alert_engine: AlertEngine,
    tenant_id: int = 1,
) -> DetectionIngestionResponse:
    """Ingest a batch of ML Detection events."""
    return _ingest_detections(db, DetectionSource.ML, events, alert_engine, tenant_id)
