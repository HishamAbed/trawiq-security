"""Add customer session history and operator email blocks."""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0012_user_activity_and_email_blocks"
down_revision: Union[str, Sequence[str], None] = "0011_email_verification"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "user_sessions",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("tenant_user_id", sa.Integer(), nullable=True),
        sa.Column("tenant_id", sa.Integer(), nullable=True),
        sa.Column("username", sa.String(length=80), nullable=False),
        sa.Column("email", sa.String(length=320), nullable=False),
        sa.Column("full_name", sa.String(length=160), nullable=False),
        sa.Column("ip_address", sa.String(length=64), nullable=True),
        sa.Column("user_agent", sa.String(length=512), nullable=True),
        sa.Column("login_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("last_activity_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("logout_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("end_reason", sa.String(length=32), nullable=True),
        sa.ForeignKeyConstraint(["tenant_user_id"], ["tenant_users.id"], ondelete="SET NULL"),
    )
    op.create_index("ix_user_sessions_tenant_user_id", "user_sessions", ["tenant_user_id"])
    op.create_index("ix_user_sessions_tenant_id", "user_sessions", ["tenant_id"])
    op.create_index("ix_user_sessions_login_at", "user_sessions", ["login_at"])

    op.create_table(
        "blocked_emails",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("email", sa.String(length=320), nullable=False, unique=True),
        sa.Column("reason", sa.Text(), nullable=True),
        sa.Column("blocked_by", sa.String(length=80), nullable=False),
        sa.Column("deactivated_user_id", sa.Integer(), nullable=True),
        sa.Column("reactivate_on_unblock", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.ForeignKeyConstraint(["deactivated_user_id"], ["tenant_users.id"], ondelete="SET NULL"),
    )
    op.create_index("ix_blocked_emails_email", "blocked_emails", ["email"])


def downgrade() -> None:
    op.drop_index("ix_blocked_emails_email", table_name="blocked_emails")
    op.drop_table("blocked_emails")
    op.drop_index("ix_user_sessions_login_at", table_name="user_sessions")
    op.drop_index("ix_user_sessions_tenant_id", table_name="user_sessions")
    op.drop_index("ix_user_sessions_tenant_user_id", table_name="user_sessions")
    op.drop_table("user_sessions")
