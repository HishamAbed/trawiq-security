"""Alembic migration environment configuration."""

from logging.config import fileConfig

from alembic import context
from sqlalchemy import engine_from_config, pool, text
from sqlalchemy.engine import Connection

from app.core.config import get_settings
from app.db.base import Base
import app.db.models  # noqa: F401  # Ensure all models are registered on Base.metadata

config = context.config

if config.config_file_name is not None:
    fileConfig(config.config_file_name)

target_metadata = Base.metadata

# Alembic creates alembic_version.version_num as VARCHAR(32), but revision ids
# such as "0002_drop_duplicate_unique_indexes" (34 characters) are longer.
# SQLite ignores VARCHAR lengths; PostgreSQL rejects the value and the upgrade fails.
VERSION_NUM_LENGTH = 128


def get_url() -> str:
    """Resolve database URL from Alembic config override or application settings."""
    configured = config.get_main_option("sqlalchemy.url")
    if configured:
        return configured
    settings = get_settings()
    if not settings.database_url:
        raise RuntimeError(
            "DATABASE_URL must be set before running Alembic migrations."
        )
    return settings.database_url


def run_migrations_offline() -> None:
    """Run migrations in 'offline' mode."""
    url = get_url()
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,
    )

    with context.begin_transaction():
        context.run_migrations()


def ensure_version_table_fits_revision_ids(connection: Connection) -> None:
    """Create or widen alembic_version on PostgreSQL so long revision ids fit.

    Also repairs databases created before this fix, whose version column is
    still VARCHAR(32). Widening a VARCHAR column does not rewrite the table.
    """
    if connection.dialect.name != "postgresql":
        return
    connection.execute(text(
        "CREATE TABLE IF NOT EXISTS alembic_version ("
        f"version_num VARCHAR({VERSION_NUM_LENGTH}) NOT NULL, "
        "CONSTRAINT alembic_version_pkc PRIMARY KEY (version_num))"
    ))
    connection.execute(text(
        f"ALTER TABLE alembic_version ALTER COLUMN version_num TYPE VARCHAR({VERSION_NUM_LENGTH})"
    ))
    connection.commit()


def run_migrations_online() -> None:
    """Run migrations in 'online' mode."""
    configuration = config.get_section(config.config_ini_section, {})
    configuration["sqlalchemy.url"] = get_url()

    connectable = engine_from_config(
        configuration,
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )

    with connectable.connect() as connection:
        ensure_version_table_fits_revision_ids(connection)
        context.configure(
            connection=connection,
            target_metadata=target_metadata,
            compare_type=True,
        )

        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
