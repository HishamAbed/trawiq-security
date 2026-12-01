"""Persistent registry and live packet telemetry for TRAWIQ sensor agents."""

from datetime import datetime
from typing import Any

from sqlalchemy import DateTime, Float, ForeignKey, Integer, JSON, String
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, utc_now


class Sensor(Base):
    """Latest heartbeat, adapter-selection state, and capture metrics."""

    __tablename__ = "sensors"

    sensor_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id", ondelete="RESTRICT"), nullable=False, index=True, server_default="1")
    hostname: Mapped[str] = mapped_column(String(255), nullable=False)
    interfaces: Mapped[list[dict[str, Any]]] = mapped_column(
        JSON, nullable=False, default=list
    )
    active_interface: Mapped[str] = mapped_column(String(256), nullable=False)
    requested_interface: Mapped[str] = mapped_column(String(256), nullable=False)
    agent_version: Mapped[str] = mapped_column(String(64), nullable=False, default="0.1.0")
    last_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, index=True
    )
    capture_state: Mapped[str] = mapped_column(
        String(16), nullable=False, default="starting"
    )
    packet_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    byte_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    packets_per_second: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    bytes_per_second: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    last_packet_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    recent_packets: Mapped[list[dict[str, Any]]] = mapped_column(
        JSON, nullable=False, default=list
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )
