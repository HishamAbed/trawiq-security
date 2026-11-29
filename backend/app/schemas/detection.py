"""Pydantic schemas for Rules and ML detection ingestion."""

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.schemas.common import (
    DetectionSource,
    SeverityLevel,
    ensure_utc_datetime,
    validate_ip_address,
)


class _BaseDetectionIn(BaseModel):
    """Shared fields across Rules and ML detection payloads."""

    external_event_id: str | None = Field(default=None, min_length=1, max_length=128)
    external_flow_id: str | None = Field(default=None, min_length=1, max_length=128)
    flow_id: int | None = Field(default=None, ge=1)

    src_ip: str | None = None
    dst_ip: str | None = None
    src_port: int | None = Field(default=None, ge=0, le=65535)
    dst_port: int | None = Field(default=None, ge=0, le=65535)
    protocol: str | None = Field(default=None, min_length=1, max_length=32)

    detected_at: datetime
    confidence_score: float | None = Field(default=None, ge=0.0, le=1.0)
    description: str | None = Field(default=None, max_length=2000)
    recommended_action: str | None = Field(default=None, max_length=2000)
    evidence: dict[str, Any] = Field(default_factory=dict)

    @field_validator("src_ip", "dst_ip")
    @classmethod
    def check_optional_ip(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return validate_ip_address(value)

    @field_validator("protocol")
    @classmethod
    def normalize_optional_protocol(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Protocol must not be empty when provided.")
        return cleaned.upper()

    @field_validator("detected_at")
    @classmethod
    def normalize_detected_at(cls, value: datetime) -> datetime:
        return ensure_utc_datetime(value)


class RuleDetectionIn(_BaseDetectionIn):
    """Incoming detection event from the Rules Detection component."""

    rule_id: str = Field(min_length=1, max_length=128)
    rule_name: str | None = Field(default=None, min_length=1, max_length=255)
    attack_type: str = Field(min_length=1, max_length=128)
    severity: SeverityLevel = SeverityLevel.UNKNOWN
    classification_result: str = Field(default="rule_match", min_length=1, max_length=64)
    is_attack: bool = True


class MLDetectionIn(_BaseDetectionIn):
    """Incoming prediction/detection event from the ML Detection component."""

    model_name: str = Field(min_length=1, max_length=128)
    model_version: str | None = Field(default=None, min_length=1, max_length=64)
    predicted_class: str = Field(min_length=1, max_length=128)
    attack_type: str | None = Field(default=None, min_length=1, max_length=128)
    classification_result: str | None = Field(
        default=None, min_length=1, max_length=64
    )
    is_attack: bool | None = None
    severity: SeverityLevel | None = None


class RuleDetectionBatchRequest(BaseModel):
    """Batch request payload for Rules Detection events."""

    events: list[RuleDetectionIn] = Field(min_length=1)


class MLDetectionBatchRequest(BaseModel):
    """Batch request payload for ML Detection events."""

    events: list[MLDetectionIn] = Field(min_length=1)


class DetectionEventOut(BaseModel):
    """Persisted detection event representation."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    external_event_id: str | None
    flow_id: int | None
    external_flow_id: str | None
    source: DetectionSource
    attack_type: str | None
    predicted_class: str | None
    classification_result: str | None
    is_attack: bool | None
    severity: SeverityLevel | None
    confidence_score: float | None
    rule_id: str | None
    rule_name: str | None
    model_name: str | None
    model_version: str | None
    src_ip: str | None
    dst_ip: str | None
    src_port: int | None
    dst_port: int | None
    protocol: str | None
    detected_at: datetime
    evidence: dict[str, Any]
    alert_id: int | None
    created_at: datetime


class DetectionIngestionResponse(BaseModel):
    """Summary returned after ingesting Rules or ML detection events."""

    source: DetectionSource
    received_count: int
    accepted_count: int
    duplicate_count: int
    alerts_created: int
    alerts_correlated: int
    events_without_alert: int
    event_ids: list[int]
    alert_ids: list[int]
