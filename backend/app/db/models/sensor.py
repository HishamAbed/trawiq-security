"""Persistent registry for remote TRAWIQ sensor agents."""

from datetime import datetime
from typing import Any

from sqlalchemy import DateTime, Index, JSON, String
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, utc_now


class Sensor(Base):
    """Latest heartbeat and interface-selection state for one sensor agent."""

    __tablename__ = "sensors"

    sensor_id: Mapped[str] = mapped_column(String(128), primary_key=True)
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
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )

    __table_args__ = (
        Index("ix_sensors_last_seen", "last_seen"),
    )
