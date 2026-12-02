"""Add unique usernames for customer accounts.

Revision ID: 0009_tenant_usernames
Revises: 0008_password_reset_tokens
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0009_tenant_usernames"
down_revision: Union[str, Sequence[str], None] = "0008_password_reset_tokens"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("tenant_users", sa.Column("username", sa.String(length=32), nullable=True))
    # Preserve existing accounts and give each a deterministic, unique login name.
    op.execute(\"UPDATE tenant_users SET username = left(coalesce(nullif(regexp_replace(split_part(lower(email), '@', 1), '[^a-z0-9_.-]', '', 'g'), ''), 'user'), 20) || '-' || id::text WHERE username IS NULL\")
    op.alter_column("tenant_users", "username", nullable=False)
    op.create_unique_constraint("uq_tenant_users_username", "tenant_users", ["username"])


def downgrade() -> None:
    op.drop_constraint("uq_tenant_users_username", "tenant_users", type_="unique")
    op.drop_column("tenant_users", "username")
