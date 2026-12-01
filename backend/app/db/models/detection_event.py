"""SQLAlchemy model for rules and ML detection events."""

from datetime import datetime
from typing import TYPE_CHECKING, Any

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, utc_now

if TYPE_CHECKING:
    from app.db.models.alert import Alert
    from app.db.models.flow import NetworkFlow


class DetectionEvent(Base):
    """Persisted detection event from either Rules Detection or ML Detection."""

    __tablename__ = "detection_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id", ondelete="RESTRICT"), nullable=False, index=True, server_default="1")
    external_event_id: Mapped[str | None] = mapped_column(
        String(128), nullable=True, index=True
    )
    flow_id: Mapped[int | None] = mapped_column(
        ForeignKey("network_flows.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    external_flow_id: Mapped[str | None] = mapped_column(
        String(128), nullable=True, index=True
    )

    source: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    attack_type: Mapped[str | None] = mapped_column(
        String(128), nullable=True, index=True
    )
    predicted_class: Mapped[str | None] = mapped_column(String(128), nullable=True)
    classification_result: Mapped[str | None] = mapped_column(String(64), nullable=True)
    is_attack: Mapped[bool | None] = mapped_column(Boolean, nullable=True)

    severity: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    confidence_score: Mapped[float | None] = mapped_column(Float, nullable=True)

    rule_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    rule_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    model_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    model_version: Mapped[str | None] = mapped_column(String(64), nullable=True)

    src_ip: Mapped[str | None] = mapped_column(String(45), nullable=True, index=True)
    dst_ip: Mapped[str | None] = mapped_column(String(45), nullable=True, index=True)
    src_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    dst_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    protocol: Mapped[str | None] = mapped_column(String(32), nullable=True)

    detected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, index=True
    )
    evidence: Mapped[dict[str, Any]] = mapped_column(
        JSON, nullable=False, default=dict
    )

    alert_id: Mapped[int | None] = mapped_column(
        ForeignKey("alerts.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )

    flow: Mapped["NetworkFlow | None"] = relationship(
        back_populates="detection_events"
    )
    alert: Mapped["Alert | None"] = relationship(back_populates="detection_events")

    __table_args__ = (
        UniqueConstraint("tenant_id", "external_event_id", name="uq_detection_events_tenant_external_event_id"),
        Index("ix_detection_events_source_detected_at", "source", "detected_at"),
    )
