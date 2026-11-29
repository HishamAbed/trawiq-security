"""Initial schema for network_flows, alerts, and detection_events.

Revision ID: 0001_initial_schema
Revises:
Create Date: 2026-11-28 00:00:00+00:00
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "0001_initial_schema"
down_revision: Union[str, Sequence[str], None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "network_flows",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("external_flow_id", sa.String(length=128), nullable=True),
        sa.Column("src_ip", sa.String(length=45), nullable=False),
        sa.Column("dst_ip", sa.String(length=45), nullable=False),
        sa.Column("src_port", sa.Integer(), nullable=False),
        sa.Column("dst_port", sa.Integer(), nullable=False),
        sa.Column("protocol", sa.String(length=32), nullable=False),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("packet_count", sa.BigInteger(), nullable=False),
        sa.Column("byte_count", sa.BigInteger(), nullable=False),
        sa.Column("metadata", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_network_flows")),
        sa.UniqueConstraint(
            "external_flow_id", name=op.f("uq_network_flows_external_flow_id")
        ),
    )
    op.create_index(
        op.f("ix_network_flows_dst_ip"), "network_flows", ["dst_ip"], unique=False
    )
    op.create_index(
        op.f("ix_network_flows_external_flow_id"),
        "network_flows",
        ["external_flow_id"],
        unique=True,
    )
    op.create_index(
        op.f("ix_network_flows_first_seen"),
        "network_flows",
        ["first_seen"],
        unique=False,
    )
    op.create_index(
        op.f("ix_network_flows_last_seen"),
        "network_flows",
        ["last_seen"],
        unique=False,
    )
    op.create_index(
        op.f("ix_network_flows_protocol"),
        "network_flows",
        ["protocol"],
        unique=False,
    )
    op.create_index(
        "ix_network_flows_protocol_first_seen",
        "network_flows",
        ["protocol", "first_seen"],
        unique=False,
    )
    op.create_index(
        "ix_network_flows_src_dst",
        "network_flows",
        ["src_ip", "dst_ip"],
        unique=False,
    )
    op.create_index(
        op.f("ix_network_flows_src_ip"), "network_flows", ["src_ip"], unique=False
    )

    op.create_table(
        "alerts",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("attack_type", sa.String(length=128), nullable=False),
        sa.Column("severity", sa.String(length=32), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("src_ip", sa.String(length=45), nullable=True),
        sa.Column("dst_ip", sa.String(length=45), nullable=True),
        sa.Column("src_port", sa.Integer(), nullable=True),
        sa.Column("dst_port", sa.Integer(), nullable=True),
        sa.Column("protocol", sa.String(length=32), nullable=True),
        sa.Column("flow_id", sa.Integer(), nullable=True),
        sa.Column("external_flow_id", sa.String(length=128), nullable=True),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("recommended_action", sa.Text(), nullable=False),
        sa.Column("occurrence_count", sa.Integer(), nullable=False),
        sa.Column("detection_sources", sa.JSON(), nullable=False),
        sa.Column("evidence_summary", sa.JSON(), nullable=False),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["flow_id"],
            ["network_flows.id"],
            name=op.f("fk_alerts_flow_id_network_flows"),
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_alerts")),
    )
    op.create_index(
        op.f("ix_alerts_attack_type"), "alerts", ["attack_type"], unique=False
    )
    op.create_index(
        op.f("ix_alerts_created_at"), "alerts", ["created_at"], unique=False
    )
    op.create_index(op.f("ix_alerts_dst_ip"), "alerts", ["dst_ip"], unique=False)
    op.create_index(
        op.f("ix_alerts_external_flow_id"),
        "alerts",
        ["external_flow_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_alerts_first_seen"), "alerts", ["first_seen"], unique=False
    )
    op.create_index(
        "ix_alerts_flow_attack", "alerts", ["flow_id", "attack_type"], unique=False
    )
    op.create_index(op.f("ix_alerts_flow_id"), "alerts", ["flow_id"], unique=False)
    op.create_index(
        op.f("ix_alerts_last_seen"), "alerts", ["last_seen"], unique=False
    )
    op.create_index(
        op.f("ix_alerts_protocol"), "alerts", ["protocol"], unique=False
    )
    op.create_index(
        op.f("ix_alerts_severity"), "alerts", ["severity"], unique=False
    )
    op.create_index(op.f("ix_alerts_src_ip"), "alerts", ["src_ip"], unique=False)
    op.create_index(op.f("ix_alerts_status"), "alerts", ["status"], unique=False)
    op.create_index(
        "ix_alerts_status_severity", "alerts", ["status", "severity"], unique=False
    )

    op.create_table(
        "detection_events",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("external_event_id", sa.String(length=128), nullable=True),
        sa.Column("flow_id", sa.Integer(), nullable=True),
        sa.Column("external_flow_id", sa.String(length=128), nullable=True),
        sa.Column("source", sa.String(length=16), nullable=False),
        sa.Column("attack_type", sa.String(length=128), nullable=True),
        sa.Column("predicted_class", sa.String(length=128), nullable=True),
        sa.Column("classification_result", sa.String(length=64), nullable=True),
        sa.Column("is_attack", sa.Boolean(), nullable=True),
        sa.Column("severity", sa.String(length=32), nullable=True),
        sa.Column("confidence_score", sa.Float(), nullable=True),
        sa.Column("rule_id", sa.String(length=128), nullable=True),
        sa.Column("rule_name", sa.String(length=255), nullable=True),
        sa.Column("model_name", sa.String(length=128), nullable=True),
        sa.Column("model_version", sa.String(length=64), nullable=True),
        sa.Column("src_ip", sa.String(length=45), nullable=True),
        sa.Column("dst_ip", sa.String(length=45), nullable=True),
        sa.Column("src_port", sa.Integer(), nullable=True),
        sa.Column("dst_port", sa.Integer(), nullable=True),
        sa.Column("protocol", sa.String(length=32), nullable=True),
        sa.Column("detected_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("evidence", sa.JSON(), nullable=False),
        sa.Column("alert_id", sa.Integer(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["alert_id"],
            ["alerts.id"],
            name=op.f("fk_detection_events_alert_id_alerts"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["flow_id"],
            ["network_flows.id"],
            name=op.f("fk_detection_events_flow_id_network_flows"),
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_detection_events")),
        sa.UniqueConstraint(
            "external_event_id", name=op.f("uq_detection_events_external_event_id")
        ),
    )
    op.create_index(
        op.f("ix_detection_events_alert_id"),
        "detection_events",
        ["alert_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_detection_events_attack_type"),
        "detection_events",
        ["attack_type"],
        unique=False,
    )
    op.create_index(
        op.f("ix_detection_events_detected_at"),
        "detection_events",
        ["detected_at"],
        unique=False,
    )
    op.create_index(
        op.f("ix_detection_events_dst_ip"),
        "detection_events",
        ["dst_ip"],
        unique=False,
    )
    op.create_index(
        op.f("ix_detection_events_external_event_id"),
        "detection_events",
        ["external_event_id"],
        unique=True,
    )
    op.create_index(
        op.f("ix_detection_events_external_flow_id"),
        "detection_events",
        ["external_flow_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_detection_events_flow_id"),
        "detection_events",
        ["flow_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_detection_events_severity"),
        "detection_events",
        ["severity"],
        unique=False,
    )
    op.create_index(
        op.f("ix_detection_events_source"),
        "detection_events",
        ["source"],
        unique=False,
    )
    op.create_index(
        "ix_detection_events_source_detected_at",
        "detection_events",
        ["source", "detected_at"],
        unique=False,
    )
    op.create_index(
        op.f("ix_detection_events_src_ip"),
        "detection_events",
        ["src_ip"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_table("detection_events")
    op.drop_table("alerts")
    op.drop_table("network_flows")
