"""Pydantic schemas for dashboard statistics and recent network activity."""

from datetime import datetime

from pydantic import BaseModel, ConfigDict

from app.schemas.alert import AlertOut


class DashboardStatsResponse(BaseModel):
    """Database-derived alert summary statistics."""

    total_alerts: int
    new_alerts: int
    alerts_last_24h: int
    alerts_by_severity: dict[str, int]
    alerts_by_status: dict[str, int]
    alerts_by_attack_type: dict[str, int]
    recent_alerts: list[AlertOut]


class FlowActivityOut(BaseModel):
    """Compact network-flow record for the SOC activity feed."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    external_flow_id: str | None
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    first_seen: datetime
    last_seen: datetime
    packet_count: int
    byte_count: int
    metadata_json: dict[str, object] | None = None


class DetectionActivityOut(BaseModel):
    """Compact rules/ML prediction record for the SOC activity feed."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    external_event_id: str | None
    source: str
    predicted_class: str | None
    attack_type: str | None
    classification_result: str | None
    is_attack: bool | None
    confidence_score: float | None
    model_name: str | None
    model_version: str | None
    src_ip: str | None
    dst_ip: str | None
    src_port: int | None
    dst_port: int | None
    protocol: str | None
    detected_at: datetime


class DashboardActivityResponse(BaseModel):
    """Recent network flows and detection events persisted by the backend."""

    total_flows: int
    total_detections: int
    recent_flows: list[FlowActivityOut]
    recent_detections: list[DetectionActivityOut]
