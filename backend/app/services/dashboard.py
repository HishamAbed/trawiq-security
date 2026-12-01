"""Dashboard query services."""

from datetime import timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db.base import utc_now
from app.db.models.alert import Alert
from app.db.models.detection_event import DetectionEvent
from app.db.models.flow import NetworkFlow
from app.schemas.alert import AlertOut
from app.schemas.common import AlertStatus
from app.schemas.dashboard import (
    DashboardActivityResponse,
    DashboardStatsResponse,
    DetectionActivityOut,
    FlowActivityOut,
)


def get_dashboard_stats(
    db: Session,
    recent_limit: int = 10,
    tenant_id: int = 1,
) -> DashboardStatsResponse:
    """Compute database-derived alert statistics."""
    total_alerts = db.scalar(select(func.count(Alert.id)).where(Alert.tenant_id == tenant_id)) or 0

    new_alerts = (
        db.scalar(
            select(func.count(Alert.id)).where(
                Alert.tenant_id == tenant_id,
                Alert.status == AlertStatus.NEW.value
            )
        )
        or 0
    )

    cutoff_24h = utc_now() - timedelta(hours=24)
    alerts_last_24h = (
        db.scalar(
            select(func.count(Alert.id)).where(Alert.tenant_id == tenant_id, Alert.created_at >= cutoff_24h)
        )
        or 0
    )

    severity_rows = db.execute(
        select(Alert.severity, func.count(Alert.id)).where(Alert.tenant_id == tenant_id).group_by(Alert.severity)
    ).all()
    alerts_by_severity = {row[0]: int(row[1]) for row in severity_rows}

    status_rows = db.execute(
        select(Alert.status, func.count(Alert.id)).where(Alert.tenant_id == tenant_id).group_by(Alert.status)
    ).all()
    alerts_by_status = {row[0]: int(row[1]) for row in status_rows}

    attack_rows = db.execute(
        select(Alert.attack_type, func.count(Alert.id)).where(Alert.tenant_id == tenant_id).group_by(
            Alert.attack_type
        )
    ).all()
    alerts_by_attack_type = {row[0]: int(row[1]) for row in attack_rows}

    recent_orm = db.scalars(
        select(Alert)
        .where(Alert.tenant_id == tenant_id)
        .order_by(Alert.created_at.desc(), Alert.id.desc())
        .limit(recent_limit)
    ).all()
    recent_alerts = [AlertOut.model_validate(item) for item in recent_orm]

    return DashboardStatsResponse(
        total_alerts=int(total_alerts),
        new_alerts=int(new_alerts),
        alerts_last_24h=int(alerts_last_24h),
        alerts_by_severity=alerts_by_severity,
        alerts_by_status=alerts_by_status,
        alerts_by_attack_type=alerts_by_attack_type,
        recent_alerts=recent_alerts,
    )


def get_dashboard_activity(
    db: Session,
    limit: int = 20,
    tenant_id: int = 1,
) -> DashboardActivityResponse:
    """Return recent persisted flows and detection events for the SOC feed."""
    total_flows = db.scalar(select(func.count(NetworkFlow.id)).where(NetworkFlow.tenant_id == tenant_id)) or 0
    total_detections = (
        db.scalar(select(func.count(DetectionEvent.id)).where(DetectionEvent.tenant_id == tenant_id)) or 0
    )

    flow_rows = db.scalars(
        select(NetworkFlow)
        .where(NetworkFlow.tenant_id == tenant_id)
        .order_by(NetworkFlow.last_seen.desc(), NetworkFlow.id.desc())
        .limit(limit)
    ).all()
    detection_rows = db.scalars(
        select(DetectionEvent)
        .where(DetectionEvent.tenant_id == tenant_id)
        .order_by(
            DetectionEvent.detected_at.desc(),
            DetectionEvent.id.desc(),
        )
        .limit(limit)
    ).all()

    return DashboardActivityResponse(
        total_flows=int(total_flows),
        total_detections=int(total_detections),
        recent_flows=[
            FlowActivityOut.model_validate(item) for item in flow_rows
        ],
        recent_detections=[
            DetectionActivityOut.model_validate(item)
            for item in detection_rows
        ],
    )
