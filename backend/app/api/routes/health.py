"""Health and database readiness endpoints."""

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.api.deps import get_app_settings, get_database_session
from app.core.config import Settings
from app.db.session import check_database_readiness

router = APIRouter(tags=["Health"])


class HealthResponse(BaseModel):
    """Application liveness response."""

    status: str
    service: str
    version: str


class ReadinessResponse(BaseModel):
    """Application database readiness response."""

    status: str
    database: str


@router.get("/health", response_model=HealthResponse)
def health_check(settings: Settings = Depends(get_app_settings)) -> HealthResponse:
    """Return basic application liveness status."""
    return HealthResponse(
        status="ok",
        service=settings.app_name,
        version=settings.app_version,
    )


@router.get("/health/ready", response_model=ReadinessResponse)
def readiness_check(
    db: Session = Depends(get_database_session),
) -> ReadinessResponse:
    """Verify database connectivity."""
    try:
        check_database_readiness(db)
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database is unavailable.",
        ) from exc

    return ReadinessResponse(status="ready", database="ok")
