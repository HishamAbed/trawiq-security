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
    # Batch mode recreates the table on SQLite and uses normal ALTER on PostgreSQL.
    with op.batch_alter_table("tenant_users") as batch_op:
        batch_op.alter_column(
            "username",
            existing_type=sa.String(length=80),
            nullable=False,
        )
        batch_op.create_unique_constraint(
            "uq_tenant_users_username",
            ["username"],
        )


def downgrade() -> None:
    with op.batch_alter_table("tenant_users") as batch_op:
        batch_op.drop_constraint("uq_tenant_users_username", type_="unique")
        batch_op.drop_column("username")
