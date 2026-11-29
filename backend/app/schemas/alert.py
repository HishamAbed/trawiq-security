"""Pydantic schemas for Alert management endpoints."""

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict

from app.schemas.common import AlertStatus, SeverityLevel
from app.schemas.detection import DetectionEventOut


class AlertOut(BaseModel):
    """Alert summary schema for list and status update responses."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    attack_type: str
    severity: SeverityLevel
    status: AlertStatus
    src_ip: str | None
    dst_ip: str | None
    src_port: int | None
    dst_port: int | None
    protocol: str | None
    flow_id: int | None
    external_flow_id: str | None
    description: str
    recommended_action: str
    occurrence_count: int
    detection_sources: list[str]
    evidence_summary: dict[str, Any]
    first_seen: datetime
    last_seen: datetime
    created_at: datetime
    updated_at: datetime


class AlertDetailOut(AlertOut):
    """Detailed alert representation including correlated detection events."""

    detection_events: list[DetectionEventOut]


class AlertListResponse(BaseModel):
    """Paginated list of alerts."""

    items: list[AlertOut]
    total: int
    limit: int
    offset: int


class AlertStatusUpdateRequest(BaseModel):
    """Allowed alert status transition payload."""

    status: AlertStatus
