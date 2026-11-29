"""Dashboard statistics endpoint."""

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.api.deps import get_database_session
from app.schemas.dashboard import DashboardStatsResponse
from app.services.dashboard import get_dashboard_stats

router = APIRouter(prefix="/api/v1/dashboard", tags=["Dashboard"])


@router.get("/stats", response_model=DashboardStatsResponse)
def dashboard_stats(
    recent_limit: int = Query(default=10, ge=1, le=50),
    db: Session = Depends(get_database_session),
) -> DashboardStatsResponse:
    """Return real database-derived alert statistics for the dashboard."""
    return get_dashboard_stats(db, recent_limit=recent_limit)
