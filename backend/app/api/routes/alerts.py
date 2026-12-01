"""Alert management endpoints.

## Alert Status Transition Policy
--------------------------------------------------------------------
The team has not agreed on a mandatory state-machine for alert status
transitions.  Therefore the backend currently allows **any transition between
valid statuses** via the PATCH endpoint.

Recommended transition workflow for team review:
    new  →  investigating  →  resolved
    new  →  false_positive
    investigating  →  resolved
    investigating  →  false_positive
    resolved  →  investigating  (re-open)
    false_positive  →  investigating  (re-open)

Until this policy is formally adopted, the PATCH endpoint validates only that
the supplied status is a known AlertStatus value.  The comment below marks
where a transition guard can be inserted once the team approves a policy.
"""

from datetime import datetime
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import asc, desc, func, select
from sqlalchemy.exc import OperationalError, SQLAlchemyError
from sqlalchemy.orm import Session, selectinload

from app.api.deps import get_app_settings, get_current_tenant_id, get_database_session
from app.api.error_handlers import classify_db_error, log_db_error
from app.core.config import Settings
from app.db.base import utc_now
from app.db.models.alert import Alert
from app.schemas.alert import (
    AlertDetailOut,
    AlertListResponse,
    AlertOut,
    AlertStatusUpdateRequest,
)
from app.schemas.common import (
    AlertStatus,
    SeverityLevel,
    ensure_utc_datetime,
    validate_ip_address,
)

router = APIRouter(prefix="/api/v1/alerts", tags=["Alerts"])

SORT_COLUMNS = {
    "id": Alert.id,
    "created_at": Alert.created_at,
    "first_seen": Alert.first_seen,
    "last_seen": Alert.last_seen,
    "severity": Alert.severity,
    "status": Alert.status,
    "occurrence_count": Alert.occurrence_count,
}


@router.get("", response_model=AlertListResponse)
def list_alerts(
    status_filter: AlertStatus | None = Query(default=None, alias="status"),
    severity: SeverityLevel | None = Query(default=None),
    attack_type: str | None = Query(default=None, min_length=1, max_length=128),
    src_ip: str | None = Query(default=None),
    dst_ip: str | None = Query(default=None),
    start_date: datetime | None = Query(default=None),
    end_date: datetime | None = Query(default=None),
    sort_by: Literal[
        "id",
        "created_at",
        "first_seen",
        "last_seen",
        "severity",
        "status",
        "occurrence_count",
    ] = Query(default="created_at"),
    sort_order: Literal["asc", "desc"] = Query(default="desc"),
    limit: int | None = Query(default=None, ge=1),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_database_session),
    settings: Settings = Depends(get_app_settings),
    tenant_id: int = Depends(get_current_tenant_id),
) -> AlertListResponse:
    """List alerts with filtering, pagination, and predictable sorting."""
    effective_limit = (
        settings.default_page_size if limit is None else min(limit, settings.max_page_size)
    )

    filters = [Alert.tenant_id == tenant_id]
    if status_filter is not None:
        filters.append(Alert.status == status_filter.value)
    if severity is not None:
        filters.append(Alert.severity == severity.value)
    if attack_type is not None:
        filters.append(Alert.attack_type == attack_type.strip())
    if src_ip is not None:
        try:
            validated_src = validate_ip_address(src_ip)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=str(exc),
            ) from exc
        filters.append(Alert.src_ip == validated_src)
    if dst_ip is not None:
        try:
            validated_dst = validate_ip_address(dst_ip)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=str(exc),
            ) from exc
        filters.append(Alert.dst_ip == validated_dst)
    if start_date is not None:
        filters.append(Alert.first_seen >= ensure_utc_datetime(start_date))
    if end_date is not None:
        filters.append(Alert.last_seen <= ensure_utc_datetime(end_date))

    total = (
        db.scalar(select(func.count(Alert.id)).where(*filters)) or 0
    )

    sort_column = SORT_COLUMNS[sort_by]
    order_fn = asc if sort_order == "asc" else desc

    rows = db.scalars(
        select(Alert)
        .where(*filters)
        .order_by(order_fn(sort_column), order_fn(Alert.id))
        .offset(offset)
        .limit(effective_limit)
    ).all()

    return AlertListResponse(
        items=[AlertOut.model_validate(row) for row in rows],
        total=int(total),
        limit=effective_limit,
        offset=offset,
    )


@router.get("/{alert_id}", response_model=AlertDetailOut)
def get_alert_detail(
    alert_id: int,
    db: Session = Depends(get_database_session),
    tenant_id: int = Depends(get_current_tenant_id),
) -> AlertDetailOut:
    """Retrieve complete alert details including correlated detection events."""
    alert = db.scalar(
        select(Alert)
        .options(selectinload(Alert.detection_events))
        .where(Alert.id == alert_id, Alert.tenant_id == tenant_id)
    )
    if alert is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Alert {alert_id} not found.",
        )

    return AlertDetailOut.model_validate(alert)


@router.patch("/{alert_id}", response_model=AlertOut)
def update_alert_status(
    alert_id: int,
    payload: AlertStatusUpdateRequest,
    db: Session = Depends(get_database_session),
    tenant_id: int = Depends(get_current_tenant_id),
) -> AlertOut:
    """Update the workflow status of an existing alert.

    Any transition between valid AlertStatus values is accepted.  See the
    module docstring for the recommended (unapproved) transition policy.
    """
    alert = db.scalar(select(Alert).where(Alert.id == alert_id, Alert.tenant_id == tenant_id))
    if alert is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Alert {alert_id} not found.",
        )

    alert.status = payload.status.value
    alert.updated_at = utc_now()
    try:
        db.commit()
        db.refresh(alert)
    except SQLAlchemyError as exc:
        db.rollback()
        log_db_error(exc, context="alert status update")
        http_status, message = classify_db_error(exc)
        raise HTTPException(status_code=http_status, detail=message) from exc

    return AlertOut.model_validate(alert)
