"""Dashboard statistics and live activity endpoints."""

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.api.deps import get_current_tenant_id, get_database_session
from app.schemas.dashboard import (
    DashboardActivityResponse,
    DashboardStatsResponse,
)
from app.services.dashboard import (
    get_dashboard_activity,
    get_dashboard_stats,
)

router = APIRouter(prefix="/api/v1/dashboard", tags=["Dashboard"])


@router.get("/stats", response_model=DashboardStatsResponse)
def dashboard_stats(
    recent_limit: int = Query(default=10, ge=1, le=50),
    db: Session = Depends(get_database_session),
    tenant_id: int = Depends(get_current_tenant_id),
) -> DashboardStatsResponse:
    """Return real database-derived alert statistics."""
    return get_dashboard_stats(db, recent_limit=recent_limit, tenant_id=tenant_id)


@router.get("/activity", response_model=DashboardActivityResponse)
def dashboard_activity(
    limit: int = Query(default=20, ge=1, le=100),
    db: Session = Depends(get_database_session),
    tenant_id: int = Depends(get_current_tenant_id),
) -> DashboardActivityResponse:
    """Return recent network flows and rule/ML detection events."""
    return get_dashboard_activity(db, limit=limit, tenant_id=tenant_id)
