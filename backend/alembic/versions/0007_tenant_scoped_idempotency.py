"""Make external flow and event identifiers unique per tenant.

Revision ID: 0007_tenant_scoped_idempotency
Revises: 0006_tenant_identity_and_sensor_credentials
"""

from typing import Sequence, Union

from alembic import op


revision: str = "0007_tenant_scoped_idempotency"
down_revision: Union[str, Sequence[str], None] = "0006_tenant_identity_and_sensor_credentials"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.batch_alter_table("network_flows") as batch_op:
        batch_op.drop_constraint("uq_network_flows_external_flow_id", type_="unique")
        batch_op.create_unique_constraint(
            "uq_network_flows_tenant_external_flow_id",
            ["tenant_id", "external_flow_id"],
        )

    with op.batch_alter_table("detection_events") as batch_op:
        batch_op.drop_constraint("uq_detection_events_external_event_id", type_="unique")
        batch_op.create_unique_constraint(
            "uq_detection_events_tenant_external_event_id",
            ["tenant_id", "external_event_id"],
        )


def downgrade() -> None:
    with op.batch_alter_table("detection_events") as batch_op:
        batch_op.drop_constraint("uq_detection_events_tenant_external_event_id", type_="unique")
        batch_op.create_unique_constraint(
            "uq_detection_events_external_event_id",
            ["external_event_id"],
        )

    with op.batch_alter_table("network_flows") as batch_op:
        batch_op.drop_constraint("uq_network_flows_tenant_external_flow_id", type_="unique")
        batch_op.create_unique_constraint(
            "uq_network_flows_external_flow_id",
            ["external_flow_id"],
        )
