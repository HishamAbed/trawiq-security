"""Add persistent sensor registry and remote interface selection.

Revision ID: 0003_sensor_registry
Revises: 0002_drop_duplicate_unique_indexes
Create Date: 2026-11-29 00:00:00+00:00
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "0003_sensor_registry"
down_revision: Union[str, Sequence[str], None] = "0002_drop_duplicate_unique_indexes"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "sensors",
        sa.Column("sensor_id", sa.String(length=128), nullable=False),
        sa.Column("hostname", sa.String(length=255), nullable=False),
        sa.Column("interfaces", sa.JSON(), nullable=False),
        sa.Column("active_interface", sa.String(length=256), nullable=False),
        sa.Column("requested_interface", sa.String(length=256), nullable=False),
        sa.Column("agent_version", sa.String(length=64), nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("sensor_id", name=op.f("pk_sensors")),
    )
    op.create_index(op.f("ix_sensors_last_seen"), "sensors", ["last_seen"], unique=False)


def downgrade() -> None:
    op.drop_index(op.f("ix_sensors_last_seen"), table_name="sensors")
    op.drop_table("sensors")
