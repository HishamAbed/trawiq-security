"""Add tenant users, single-use enrollment tokens, and device credentials.

Revision ID: 0006_tenant_identity_and_sensor_credentials
Revises: 0005_tenant_ownership
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "0006_tenant_identity_and_sensor_credentials"
down_revision: Union[str, Sequence[str], None] = "0005_tenant_ownership"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "tenant_users",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("tenant_id", sa.Integer(), nullable=False),
        sa.Column("email", sa.String(length=320), nullable=False),
        sa.Column("password_hash", sa.String(length=255), nullable=False),
        sa.Column("role", sa.String(length=32), nullable=False, server_default="customer"),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.UniqueConstraint("tenant_id", "email", name="uq_tenant_users_email"),
    )
    op.create_index("ix_tenant_users_tenant_id", "tenant_users", ["tenant_id"])

    op.create_table(
        "sensor_enrollment_tokens",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("tenant_id", sa.Integer(), nullable=False),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("consumed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.UniqueConstraint("token_hash", name="uq_sensor_enrollment_tokens_hash"),
    )
    op.create_index(
        "ix_sensor_enrollment_tokens_tenant_id",
        "sensor_enrollment_tokens",
        ["tenant_id"],
    )

    op.create_table(
        "sensor_credentials",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("tenant_id", sa.Integer(), nullable=False),
        sa.Column("sensor_id", sa.String(length=128), nullable=False),
        sa.Column("credential_hash", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["sensor_id"], ["sensors.sensor_id"], ondelete="CASCADE"),
        sa.UniqueConstraint("sensor_id", name="uq_sensor_credentials_sensor_id"),
        sa.UniqueConstraint("credential_hash", name="uq_sensor_credentials_hash"),
    )
    op.create_index("ix_sensor_credentials_tenant_id", "sensor_credentials", ["tenant_id"])


def downgrade() -> None:
    op.drop_index("ix_sensor_credentials_tenant_id", table_name="sensor_credentials")
    op.drop_table("sensor_credentials")
    op.drop_index("ix_sensor_enrollment_tokens_tenant_id", table_name="sensor_enrollment_tokens")
    op.drop_table("sensor_enrollment_tokens")
    op.drop_index("ix_tenant_users_tenant_id", table_name="tenant_users")
    op.drop_table("tenant_users")
