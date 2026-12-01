"""FastAPI dependency providers."""

from fastapi import Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.db.session import get_db
from app.db.models.sensor_credential import SensorCredential
from app.db.models.tenant import Tenant
from app.db.models.tenant_user import TenantUser
from app.services.identity import hash_secret
from app.db.base import utc_now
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


def get_current_tenant_id(
    request: Request,
    db: Session = Depends(get_database_session),
) -> int:
    """Resolve tenant from a validated device credential or signed browser session."""
    sensor_key = getattr(request.state, "sensor_key", None)
    if sensor_key:
        credential = db.scalar(
            select(SensorCredential).where(
                SensorCredential.credential_hash == hash_secret(sensor_key),
                SensorCredential.revoked_at.is_(None),
            )
        )
        if credential is None:
            raise HTTPException(status_code=401, detail="Invalid or revoked sensor credential.")
        credential.last_used_at = utc_now()
        request.state.sensor_id = credential.sensor_id
        request.state.tenant_id = credential.tenant_id
        request.state.user_role = "sensor"
        db.commit()
    tenant_id = getattr(request.state, "tenant_id", None)
    if tenant_id is None:
        raise HTTPException(status_code=401, detail="Authenticated tenant context is missing.")
    if getattr(request.state, "user_role", None) == "customer":
        try:
            user = db.get(TenantUser, int(request.state.user_id))
        except (TypeError, ValueError):
            user = None
        tenant = db.get(Tenant, int(tenant_id))
        if not user or not user.is_active or user.tenant_id != int(tenant_id) or not tenant or not tenant.is_active:
            raise HTTPException(status_code=401, detail="Customer account or workspace is inactive.")
    return int(tenant_id)
