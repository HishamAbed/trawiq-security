"""Pydantic schemas for sensor heartbeats and remote interface selection."""

from datetime import datetime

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


class SensorHeartbeatRequest(BaseModel):
    """Periodic sensor heartbeat containing the host's available interfaces."""

    sensor_id: str = Field(min_length=1, max_length=128)
    hostname: str = Field(min_length=1, max_length=255)
    interfaces: list[SensorInterfaceIn] = Field(default_factory=list, max_length=64)
    active_interface: str = Field(min_length=1, max_length=256)
    agent_version: str = Field(default="0.1.0", max_length=64)


class SensorHeartbeatResponse(BaseModel):
    """Current server-side interface instruction returned to the sensor."""

    sensor_id: str
    active_interface: str
    requested_interface: str


class SensorInterfaceOut(SensorInterfaceIn):
    """Discovered interface exposed to an authenticated dashboard operator."""


class SensorOut(BaseModel):
    """Sensor registry record for the SOC dashboard."""

    model_config = ConfigDict(from_attributes=True)

    sensor_id: str
    hostname: str
    interfaces: list[SensorInterfaceOut]
    active_interface: str
    requested_interface: str
    agent_version: str
    last_seen: datetime


class SensorListResponse(BaseModel):
    """List of sensors recently or previously seen by the backend."""

    items: list[SensorOut]


class SensorInterfaceSelectionRequest(BaseModel):
    """Operator request to move a sensor to a discovered adapter."""

    interface_name: str = Field(min_length=1, max_length=256)
