"""Add unique usernames to tenant users."""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0009_tenant_usernames"
down_revision: Union[str, Sequence[str], None] = "0008_password_reset_tokens"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("tenant_users", sa.Column("username", sa.String(length=80), nullable=True))
    # Existing customers receive a deterministic username based on their row ID.
    op.execute("UPDATE tenant_users SET username = 'user_' || id WHERE username IS NULL")
    op.alter_column("tenant_users", "username", existing_type=sa.String(length=80), nullable=False)
    op.create_unique_constraint("uq_tenant_users_username", "tenant_users", ["username"])


def downgrade() -> None:
    op.drop_constraint("uq_tenant_users_username", "tenant_users", type_="unique")
    op.drop_column("tenant_users", "username")
