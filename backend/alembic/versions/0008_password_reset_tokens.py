"""Add one-time password reset tokens.

Revision ID: 0008_password_reset_tokens
Revises: 0007_tenant_scoped_idempotency
"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa

revision: str = "0008_password_reset_tokens"
down_revision: Union[str, Sequence[str], None] = "0007_tenant_scoped_idempotency"
branch_labels = None
depends_on = None

def upgrade() -> None:
    op.create_table(
        "password_reset_tokens",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("tenant_user_id", sa.Integer(), sa.ForeignKey("tenant_users.id", ondelete="CASCADE"), nullable=False),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("token_hash", name="uq_password_reset_tokens_token_hash"),
    )
    op.create_index("ix_password_reset_tokens_tenant_user_id", "password_reset_tokens", ["tenant_user_id"])
    op.create_index("ix_password_reset_tokens_expires_at", "password_reset_tokens", ["expires_at"])

def downgrade() -> None:
    op.drop_index("ix_password_reset_tokens_expires_at", table_name="password_reset_tokens")
    op.drop_index("ix_password_reset_tokens_tenant_user_id", table_name="password_reset_tokens")
    op.drop_table("password_reset_tokens")
