"""FastAPI dependency providers."""

from fastapi import Depends, Request
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.db.session import get_db
from app.services.alert_engine import AlertEngine


def get_app_settings() -> Settings:
    """Provide application settings."""
    return get_settings()


def get_alert_engine(
    settings: Settings = Depends(get_app_settings),
) -> AlertEngine:
    """Provide an AlertEngine instance configured with current settings."""
    return AlertEngine(settings=settings)


DbSession = Session
get_database_session = get_db


def get_current_tenant_id(request: Request) -> int:
    """Return the tenant resolved by the authentication middleware."""
    tenant_id = getattr(request.state, "tenant_id", None)
    if tenant_id is None:
        raise PermissionError("Authenticated tenant context is missing.")
    return int(tenant_id)
