"""Tests verifying Alembic initial migration upgrade and downgrade."""

from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect


def test_alembic_upgrade_and_downgrade(tmp_path: Path) -> None:
    db_file = tmp_path / "alembic_test.db"
    db_url = f"sqlite+pysqlite:///{db_file.as_posix()}"

    backend_dir = Path(__file__).resolve().parent.parent
    alembic_cfg = Config(str(backend_dir / "alembic.ini"))
    alembic_cfg.set_main_option("script_location", str(backend_dir / "alembic"))
    alembic_cfg.set_main_option("sqlalchemy.url", db_url)

    command.upgrade(alembic_cfg, "head")

    engine = create_engine(db_url)
    tables = set(inspect(engine).get_table_names())
    assert {"network_flows", "detection_events", "alerts", "sensors", "tenants", "tenant_users", "sensor_enrollment_tokens", "sensor_credentials"}.issubset(tables)
    for table in ("network_flows", "detection_events", "alerts", "sensors"):
        columns = {column["name"] for column in inspect(engine).get_columns(table)}
        assert "tenant_id" in columns
    with engine.connect() as connection:
        tenant = connection.exec_driver_sql("SELECT id, slug FROM tenants WHERE id = 1").one()
        assert tenant.slug == "legacy-operator"
    flow_constraints = inspect(engine).get_unique_constraints("network_flows")
    event_constraints = inspect(engine).get_unique_constraints("detection_events")
    assert any(
        item["column_names"] == ["tenant_id", "external_flow_id"]
        for item in flow_constraints
    )
    assert any(
        item["column_names"] == ["tenant_id", "external_event_id"]
        for item in event_constraints
    )

    sensor_columns = {column["name"] for column in inspect(engine).get_columns("sensors")}
    assert {
        "capture_state",
        "packet_count",
        "byte_count",
        "packets_per_second",
        "bytes_per_second",
        "last_packet_at",
        "recent_packets",
    }.issubset(sensor_columns)
    engine.dispose()

    command.downgrade(alembic_cfg, "base")

    engine = create_engine(db_url)
    tables_after = set(inspect(engine).get_table_names())
    assert "network_flows" not in tables_after
    assert "detection_events" not in tables_after
    assert "alerts" not in tables_after
    assert "sensors" not in tables_after
    assert "tenants" not in tables_after
    assert "tenant_users" not in tables_after
    assert "sensor_enrollment_tokens" not in tables_after
    assert "sensor_credentials" not in tables_after
    engine.dispose()
