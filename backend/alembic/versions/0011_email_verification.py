"""Add customer email verification."""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa

revision: str = "0011_email_verification"
down_revision: Union[str, Sequence[str], None] = "0010_sensor_pairing_sessions"
branch_labels = None
depends_on = None

def upgrade() -> None:
    op.add_column("tenant_users", sa.Column("is_verified", sa.Boolean(), nullable=False, server_default=sa.true()))
    op.create_table(
        "email_verification_tokens",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("tenant_user_id", sa.Integer(), nullable=False),
        sa.Column("token_hash", sa.String(length=64), nullable=False, unique=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.ForeignKeyConstraint(["tenant_user_id"], ["tenant_users.id"], ondelete="CASCADE"),
    )
    op.create_index("ix_email_verification_tokens_tenant_user_id", "email_verification_tokens", ["tenant_user_id"])
    op.create_index("ix_email_verification_tokens_expires_at", "email_verification_tokens", ["expires_at"])

def downgrade() -> None:
    op.drop_index("ix_email_verification_tokens_expires_at", table_name="email_verification_tokens")
    op.drop_index("ix_email_verification_tokens_tenant_user_id", table_name="email_verification_tokens")
    op.drop_table("email_verification_tokens")
    op.drop_column("tenant_users", "is_verified")
