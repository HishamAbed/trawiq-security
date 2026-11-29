"""Pydantic schemas for dashboard statistics."""

from pydantic import BaseModel

from app.schemas.alert import AlertOut


class DashboardStatsResponse(BaseModel):
    """Database-derived dashboard summary statistics."""

    total_alerts: int
    new_alerts: int
    alerts_last_24h: int
    alerts_by_severity: dict[str, int]
    alerts_by_status: dict[str, int]
    alerts_by_attack_type: dict[str, int]
    recent_alerts: list[AlertOut]
