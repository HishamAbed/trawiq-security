"""Add live packet counters and recent packet-header telemetry to sensors.

Revision ID: 0004_live_packet_telemetry
Revises: 0003_sensor_registry
Create Date: 2026-11-29 20:00:00+00:00
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "0004_live_packet_telemetry"
down_revision: Union[str, Sequence[str], None] = "0003_sensor_registry"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "sensors",
        sa.Column(
            "capture_state",
            sa.String(length=16),
            nullable=False,
            server_default="starting",
        ),
    )
    op.add_column(
        "sensors",
        sa.Column("packet_count", sa.Integer(), nullable=False, server_default="0"),
    )
    op.add_column(
        "sensors",
        sa.Column("byte_count", sa.Integer(), nullable=False, server_default="0"),
    )
    op.add_column(
        "sensors",
        sa.Column("packets_per_second", sa.Float(), nullable=False, server_default="0"),
    )
    op.add_column(
        "sensors",
        sa.Column("bytes_per_second", sa.Float(), nullable=False, server_default="0"),
    )
    op.add_column(
        "sensors",
        sa.Column("last_packet_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "sensors",
        sa.Column(
            "recent_packets",
            sa.JSON(),
            nullable=False,
            server_default=sa.text("'[]'"),
        ),
    )


def downgrade() -> None:
    op.drop_column("sensors", "recent_packets")
    op.drop_column("sensors", "last_packet_at")
    op.drop_column("sensors", "bytes_per_second")
    op.drop_column("sensors", "packets_per_second")
    op.drop_column("sensors", "byte_count")
    op.drop_column("sensors", "packet_count")
    op.drop_column("sensors", "capture_state")
