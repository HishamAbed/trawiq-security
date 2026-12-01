"""SQLAlchemy model for normalized network flow records."""

from datetime import datetime
from typing import TYPE_CHECKING, Any

from sqlalchemy import BigInteger, DateTime, ForeignKey, Index, Integer, JSON, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, utc_now

if TYPE_CHECKING:
    from app.db.models.alert import Alert
    from app.db.models.detection_event import DetectionEvent


class NetworkFlow(Base):
    """Persisted normalized network flow record."""

    __tablename__ = "network_flows"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    tenant_id: Mapped[int] = mapped_column(ForeignKey("tenants.id", ondelete="RESTRICT"), nullable=False, index=True, server_default="1")
    external_flow_id: Mapped[str | None] = mapped_column(
        String(128), nullable=True, index=True
    )
    src_ip: Mapped[str] = mapped_column(String(45), nullable=False, index=True)
    dst_ip: Mapped[str] = mapped_column(String(45), nullable=False, index=True)
    src_port: Mapped[int] = mapped_column(Integer, nullable=False)
    dst_port: Mapped[int] = mapped_column(Integer, nullable=False)
    protocol: Mapped[str] = mapped_column(String(32), nullable=False, index=True)

    first_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, index=True
    )
    last_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, index=True
    )
    packet_count: Mapped[int] = mapped_column(BigInteger, nullable=False)
    byte_count: Mapped[int] = mapped_column(BigInteger, nullable=False)

    metadata_json: Mapped[dict[str, Any]] = mapped_column(
        "metadata", JSON, nullable=False, default=dict
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )

    detection_events: Mapped[list["DetectionEvent"]] = relationship(
        back_populates="flow"
    )
    alerts: Mapped[list["Alert"]] = relationship(back_populates="flow")

    __table_args__ = (
        UniqueConstraint("tenant_id", "external_flow_id", name="uq_network_flows_tenant_external_flow_id"),
        Index("ix_network_flows_src_dst", "src_ip", "dst_ip"),
        Index("ix_network_flows_protocol_first_seen", "protocol", "first_seen"),
    )
