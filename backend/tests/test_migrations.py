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
    assert {"network_flows", "detection_events", "alerts", "sensors"}.issubset(tables)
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
    engine.dispose()
