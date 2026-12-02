"""Application configuration via environment variables."""

from functools import lru_cache
from typing import Literal

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_POSTGRESQL_DRIVERS = frozenset({
    "postgresql",
    "postgresql+psycopg",
    "postgresql+psycopg2",
    "postgresql+asyncpg",
    "postgresql+pg8000",
})


def _is_postgresql_url(url: str) -> bool:
    """Return True when the URL scheme names a supported PostgreSQL driver.

    Uses SQLAlchemy's URL parsing to extract the dialect portion instead of
    weak prefix matching.  Accepts both the bare ``postgresql`` scheme and all
    ``postgresql+<driver>`` variants supported by SQLAlchemy.
    """
    try:
        from sqlalchemy.engine import make_url
        parsed = make_url(url)
        # dialect_driver is e.g. "postgresql+psycopg" or just "postgresql"
        dialect = parsed.get_dialect().name  # type: ignore[attr-defined]
        return dialect == "postgresql"
    except Exception:
        # Malformed URL – fail conservative: not recognised as PostgreSQL.
        return False


class Settings(BaseSettings):
    """Runtime settings loaded from environment variables and optional .env file."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    app_env: Literal["development", "test", "production"] = "development"
    app_name: str = "TRAWIQ Security Backend"
    app_version: str = "0.1.0"
    debug: bool = False
    log_level: str = "INFO"

    admin_username: str | None = None
    admin_password: str | None = None
    session_secret: str | None = None
    ingest_api_key: str | None = None
    resend_api_key: str | None = None
    password_reset_from_email: str = "TRAWIQ Security <onboarding@resend.dev>"
    public_app_url: str = "https://trawiq-security.vercel.app"
    session_duration_seconds: int = Field(default=28800, ge=300, le=604800)

    database_url: str | None = Field(
        default=None,
        description=(
            "SQLAlchemy connection URL.  Production requires a PostgreSQL URL "
            "(e.g. postgresql+psycopg://user:pass@host:5432/db)."
        ),
    )

    max_flow_batch_size: int = Field(default=1000, ge=1, le=10000)
    max_detection_batch_size: int = Field(default=500, ge=1, le=5000)
    default_page_size: int = Field(default=50, ge=1, le=200)
    max_page_size: int = Field(default=200, ge=1, le=1000)

    # Alert Engine ML policy:
    # By default, ML predictions require an explicit attack decision flag
    # (e.g., is_attack=True or classification_result='attack') before generating
    # a confirmed attack alert.
    ml_require_explicit_decision: bool = True
    ml_confidence_threshold: float | None = Field(default=None, ge=0.0, le=1.0)

    @field_validator("ml_confidence_threshold", mode="before")
    @classmethod
    def empty_str_to_none(cls, value: object) -> object:
        """Allow empty string in .env to represent None."""
        if value == "":
            return None
        return value

    @field_validator("database_url", mode="before")
    @classmethod
    def strip_database_url(cls, value: object) -> object:
        """Normalize empty database URL strings to None."""
        if isinstance(value, str):
            stripped = value.strip()
            if stripped.startswith("postgres://"):
                return "postgresql+psycopg://" + stripped[len("postgres://"):]
            if stripped.startswith("postgresql://"):
                return "postgresql+psycopg://" + stripped[len("postgresql://"):]
            return stripped or None
        return value

    @model_validator(mode="after")
    def validate_production_database(self) -> "Settings":
        """Ensure required database configuration is present and valid in production.

        Uses SQLAlchemy dialect resolution (not simple prefix matching) so that
        both ``postgresql`` and ``postgresql+<driver>`` URLs pass while
        ``sqlite``, ``mysql``, or malformed URLs are rejected.
        """
        if self.app_env == "production":
            if not self.admin_username or not self.admin_password or len(self.admin_password) < 16:
                raise ValueError("ADMIN_USERNAME and an ADMIN_PASSWORD of at least 16 characters are required in production.")
            if not self.session_secret or len(self.session_secret) < 32:
                raise ValueError("SESSION_SECRET must contain at least 32 characters in production.")
            if not self.ingest_api_key or len(self.ingest_api_key) < 32:
                raise ValueError("INGEST_API_KEY must contain at least 32 characters in production.")
            if not self.database_url:
                raise ValueError(
                    "DATABASE_URL must be set when APP_ENV=production."
                )
            if not _is_postgresql_url(self.database_url):
                raise ValueError(
                    "DATABASE_URL must use a supported PostgreSQL dialect "
                    "(e.g. postgresql+psycopg://...) when APP_ENV=production.  "
                    f"Received scheme does not resolve to PostgreSQL: "
                    f"{self.database_url!r}."
                )
        return self


@lru_cache
def get_settings() -> Settings:
    """Return cached application settings."""
    return Settings()
