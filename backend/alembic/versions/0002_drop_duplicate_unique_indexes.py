"""Drop duplicate unique index on external_flow_id and external_event_id.

The initial migration (0001) created both a UniqueConstraint and a separate
unique Index on `external_flow_id` (network_flows) and `external_event_id`
(detection_events).  This results in two database structures enforcing the same
uniqueness rule, which is redundant.

Decision:
- Keep the UniqueConstraint (enforced by the database constraint system,
  readable in information_schema, and cleaner for Alembic autogenerate).
- Drop the duplicate unique Index that SQLAlchemy also auto-generated from
  the `unique=True, index=True` column declaration.

Revision ID: 0002_drop_duplicate_unique_indexes
Revises: 0001_initial_schema
Create Date: 2026-11-28 21:00:00+00:00
"""

from typing import Sequence, Union

from alembic import op


revision: str = "0002_drop_duplicate_unique_indexes"
down_revision: Union[str, Sequence[str], None] = "0001_initial_schema"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # Drop the unique index; the unique constraint on the same column remains.
    # Wrapped in try/except to handle databases (e.g. SQLite) that may not
    # have created separate index + constraint structures.
    with op.batch_alter_table("network_flows") as batch_op:
        try:
            batch_op.drop_index("ix_network_flows_external_flow_id")
        except Exception:
            pass  # Index may not exist in all environments.

    with op.batch_alter_table("detection_events") as batch_op:
        try:
            batch_op.drop_index("ix_detection_events_external_event_id")
        except Exception:
            pass  # Index may not exist in all environments.


def downgrade() -> None:
    # Recreate the (now redundant) unique indexes if rolling back.
    with op.batch_alter_table("detection_events") as batch_op:
        batch_op.create_index(
            "ix_detection_events_external_event_id",
            ["external_event_id"],
            unique=True,
        )

    with op.batch_alter_table("network_flows") as batch_op:
        batch_op.create_index(
            "ix_network_flows_external_flow_id",
            ["external_flow_id"],
            unique=True,
        )
