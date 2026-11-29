"""Pydantic schemas for network flow ingestion and responses."""

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.schemas.common import ensure_utc_datetime, validate_ip_address


class FlowRecordIn(BaseModel):
    """Normalized network flow record received from preprocessing."""

    external_flow_id: str | None = Field(default=None, min_length=1, max_length=128)
    src_ip: str
    dst_ip: str
    src_port: int = Field(ge=0, le=65535)
    dst_port: int = Field(ge=0, le=65535)
    protocol: str = Field(min_length=1, max_length=32)
    first_seen: datetime
    last_seen: datetime
    packet_count: int = Field(ge=0)
    byte_count: int = Field(ge=0)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("src_ip", "dst_ip")
    @classmethod
    def check_ip(cls, value: str) -> str:
        return validate_ip_address(value)

    @field_validator("protocol")
    @classmethod
    def normalize_protocol(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Protocol must not be empty.")
        return cleaned.upper()

    @field_validator("first_seen", "last_seen")
    @classmethod
    def normalize_timestamps(cls, value: datetime) -> datetime:
        return ensure_utc_datetime(value)

    @model_validator(mode="after")
    def validate_time_order(self) -> "FlowRecordIn":
        if self.last_seen < self.first_seen:
            raise ValueError("last_seen must be greater than or equal to first_seen.")
        return self


class FlowBatchRequest(BaseModel):
    """Batch request payload for network flow ingestion."""

    flows: list[FlowRecordIn] = Field(min_length=1)


class FlowOut(BaseModel):
    """Persisted network flow representation."""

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
    metadata_json: dict[str, Any]
    created_at: datetime


class FlowIngestionResponse(BaseModel):
    """Summary returned after ingesting a batch of network flows."""

    received_count: int
    accepted_count: int
    duplicate_count: int
    flow_ids: list[int]
