"""Add short-lived browser-authorized sensor pairing sessions."""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0010_sensor_pairing_sessions"
down_revision: Union[str, Sequence[str], None] = "0009_tenant_usernames"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "sensor_pairing_sessions",
        sa.Column("id", sa.String(length=96), primary_key=True),
        sa.Column("poll_secret_hash", sa.String(length=64), nullable=False),
        sa.Column("sensor_id", sa.String(length=128), nullable=False),
        sa.Column("hostname", sa.String(length=255), nullable=False),
        sa.Column("tenant_id", sa.Integer(), nullable=True),
        sa.Column("enrollment_code", sa.String(length=256), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("authorized_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
    )
    op.create_index("ix_sensor_pairing_sessions_tenant_id", "sensor_pairing_sessions", ["tenant_id"])


def downgrade() -> None:
    op.drop_index("ix_sensor_pairing_sessions_tenant_id", table_name="sensor_pairing_sessions")
    op.drop_table("sensor_pairing_sessions")
