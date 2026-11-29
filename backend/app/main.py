"""FastAPI application factory and middleware setup."""

import logging
import time

from fastapi import FastAPI, Request, status
from fastapi.responses import FileResponse, JSONResponse
from pathlib import Path

from app.api.routes.alerts import router as alerts_router
from app.api.routes.dashboard import router as dashboard_router
from app.api.routes.detections import router as detections_router
from app.api.routes.flows import router as flows_router
from app.api.routes.health import router as health_router
from app.core.config import get_settings
from app.core.logging import configure_logging

logger = logging.getLogger("trawiq.backend")


def create_app() -> FastAPI:
    """Create and configure the FastAPI application instance."""
    settings = get_settings()
    configure_logging(settings.log_level)

    application = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        description=(
            "TRAWIQ Security NIDS Backend & Alert Engine API for flow ingestion, "
            "Rules/ML detection ingestion, alert correlation, and dashboard statistics."
        ),
        docs_url="/docs",
        redoc_url="/redoc",
    )

    @application.middleware("http")
    async def request_logging_middleware(request: Request, call_next):
        start = time.perf_counter()
        response = await call_next(request)
        duration_ms = (time.perf_counter() - start) * 1000.0
        logger.info(
            "%s %s -> %s (%.2f ms)",
            request.method,
            request.url.path,
            response.status_code,
            duration_ms,
        )
        return response

    @application.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception):
        logger.exception("Unhandled error during %s %s", request.method, request.url.path)
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": "Internal server error."},
        )


    @application.get("/", include_in_schema=False)
    def dashboard_index():
        """Serve the SOC dashboard from the same origin as the API."""
        dashboard_file = Path(__file__).resolve().parents[2] / "dashboard" / "index.html"
        return FileResponse(dashboard_file)

    application.include_router(health_router)
    application.include_router(flows_router)
    application.include_router(detections_router)
    application.include_router(alerts_router)
    application.include_router(dashboard_router)

    return application


app = create_app()
