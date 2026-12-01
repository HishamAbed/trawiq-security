"""Introduce tenant ownership for existing customer data.

Revision ID: 0005_tenant_ownership
Revises: 0004_live_packet_telemetry
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "0005_tenant_ownership"
down_revision: Union[str, Sequence[str], None] = "0004_live_packet_telemetry"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "tenants",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("name", sa.String(length=160), nullable=False),
        sa.Column("slug", sa.String(length=80), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.UniqueConstraint("slug", name="uq_tenants_slug"),
    )
    op.create_index("ix_tenants_slug", "tenants", ["slug"], unique=True)

    # Existing records remain together under a clearly named legacy tenant.
    op.execute(
        sa.text(
            "INSERT INTO tenants (id, name, slug, is_active, created_at) "
            "VALUES (1, 'Legacy Operator Workspace', 'legacy-operator', TRUE, CURRENT_TIMESTAMP)"
        )
    )
    if op.get_bind().dialect.name == "postgresql":
        op.execute(sa.text(
            "SELECT setval(pg_get_serial_sequence('tenants', 'id'), "
            "(SELECT MAX(id) FROM tenants))"
        ))

    for table in ("sensors", "network_flows", "detection_events", "alerts"):
        op.add_column(
            table,
            sa.Column("tenant_id", sa.Integer(), nullable=True, server_default="1"),
        )
        op.execute(sa.text(f"UPDATE {table} SET tenant_id = 1 WHERE tenant_id IS NULL"))
        with op.batch_alter_table(table) as batch_op:
            batch_op.alter_column("tenant_id", existing_type=sa.Integer(), nullable=False)
            batch_op.create_foreign_key(
                f"fk_{table}_tenant_id_tenants",
                "tenants",
                ["tenant_id"],
                ["id"],
                ondelete="RESTRICT",
            )
        op.create_index(f"ix_{table}_tenant_id", table, ["tenant_id"], unique=False)


def downgrade() -> None:
    for table in ("alerts", "detection_events", "network_flows", "sensors"):
        op.drop_index(f"ix_{table}_tenant_id", table_name=table)
        with op.batch_alter_table(table) as batch_op:
            batch_op.drop_constraint(f"fk_{table}_tenant_id_tenants", type_="foreignkey")
            batch_op.drop_column("tenant_id")
    op.drop_index("ix_tenants_slug", table_name="tenants")
    op.drop_table("tenants")
