"""Pydantic schemas for sensor heartbeats and live packet telemetry."""

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class SensorInterfaceIn(BaseModel):
    """One network adapter discovered by the sensor host."""

    name: str = Field(min_length=1, max_length=256)
    description: str | None = Field(default=None, max_length=512)
    ip: str | None = Field(default=None, max_length=64)
    mac: str | None = Field(default=None, max_length=64)
    category: str = Field(default="other", max_length=32)
    default_route: bool = False
    can_capture: bool = True


class PacketTelemetryIn(BaseModel):
    """One observed packet's header metadata; packet payloads are never stored."""

    timestamp: datetime
    interface_name: str = Field(min_length=1, max_length=256)
    direction: Literal["INBOUND", "OUTBOUND", "OBSERVED"] = "OBSERVED"
    src_ip: str | None = Field(default=None, max_length=64)
    dst_ip: str | None = Field(default=None, max_length=64)
    src_port: int | None = Field(default=None, ge=0, le=65535)
    dst_port: int | None = Field(default=None, ge=0, le=65535)
    src_mac: str | None = Field(default=None, max_length=64)
    dst_mac: str | None = Field(default=None, max_length=64)
    protocol: str = Field(min_length=1, max_length=32)
    length: int = Field(ge=0, le=10_000_000)
    layers: dict[str, dict[str, Any]] = Field(default_factory=dict)


class SensorHeartbeatRequest(BaseModel):
    """Periodic heartbeat with adapter inventory and actual capture telemetry."""

    sensor_id: str = Field(min_length=1, max_length=128)
    hostname: str = Field(min_length=1, max_length=255)
    interfaces: list[SensorInterfaceIn] = Field(default_factory=list, max_length=64)
    active_interface: str = Field(min_length=1, max_length=256)
    agent_version: str = Field(default="0.1.0", max_length=64)
    capture_state: Literal["starting", "capturing", "stopped"] = "starting"
    packet_count: int = Field(default=0, ge=0)
    byte_count: int = Field(default=0, ge=0)
    packets_per_second: float = Field(default=0, ge=0, le=10_000_000)
    bytes_per_second: float = Field(default=0, ge=0, le=1_000_000_000_000)
    last_packet_at: datetime | None = None
    recent_packets: list[PacketTelemetryIn] = Field(default_factory=list, max_length=1000)


class SensorHeartbeatResponse(BaseModel):
    """Current server-side interface instruction returned to the sensor."""

    sensor_id: str
    active_interface: str
    requested_interface: str


class SensorInterfaceOut(SensorInterfaceIn):
    """Discovered interface exposed to an authenticated dashboard operator."""


class PacketTelemetryOut(PacketTelemetryIn):
    """Persisted packet-header telemetry exposed to the SOC dashboard."""


class SensorOut(BaseModel):
    """Sensor registry record and latest actual packet-capture telemetry."""

    model_config = ConfigDict(from_attributes=True)

    sensor_id: str
    hostname: str
    interfaces: list[SensorInterfaceOut]
    active_interface: str
    requested_interface: str
    agent_version: str
    last_seen: datetime
    capture_state: str
    packet_count: int
    byte_count: int
    packets_per_second: float
    bytes_per_second: float
    last_packet_at: datetime | None
    recent_packets: list[PacketTelemetryOut]


class SensorListResponse(BaseModel):
    """List of registered sensors and their recent packet telemetry."""

    items: list[SensorOut]


class SensorInterfaceSelectionRequest(BaseModel):
    """Request a sensor to move to another capture-capable network adapter."""

    interface_name: str = Field(min_length=1, max_length=256)
