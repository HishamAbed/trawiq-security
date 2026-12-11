"""FastAPI application factory, authentication boundary, and middleware."""

import logging
import secrets
import time
from pathlib import Path

from fastapi import FastAPI, Request, status
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse

from app.api.routes.alerts import router as alerts_router
from app.api.routes.auth import router as auth_router
from app.api.routes.dashboard import router as dashboard_router
from app.api.routes.detections import router as detections_router
from app.api.routes.flows import router as flows_router
from app.api.routes.health import router as health_router
from app.api.routes.enrollment import router as enrollment_router
from app.api.routes.sensors import router as sensors_router
from app.core.auth import SESSION_COOKIE_NAME, verify_identity_session_token
from app.core.config import Settings, get_settings
from app.core.logging import configure_logging
from app.db.session import get_session_factory
from app.db.models.tenant_user import TenantUser
from app.db.models.tenant import Tenant

logger = logging.getLogger("trawiq.backend")
INGEST_PATHS = {"/api/v1/flows", "/api/v1/detections/rules", "/api/v1/detections/ml", "/api/v1/sensors/heartbeat"}
PUBLIC_PATHS = {"/", "/auth/login", "/auth/register", "/auth/verify-email", "/auth/resend-verification", "/auth/forgot-password", "/auth/reset-password", "/health", "/health/ready", "/favicon.ico", "/api/v1/sensors/enroll", "/api/v1/sensors/pairing/start"}


def create_app(settings_override: Settings | None = None) -> FastAPI:
    """Create the application with optional isolated settings for tests."""
    settings = settings_override or get_settings()
    configure_logging(settings.log_level)

    application = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        description=(
            "TRAWIQ Security protected NIDS backend for authenticated SOC access "
            "and per-device credential-authenticated sensor ingestion."
        ),
        docs_url="/docs",
        redoc_url="/redoc",
    )

    application.state.settings = settings

    @application.middleware("http")
    async def security_and_logging_middleware(request: Request, call_next):
        start = time.perf_counter()
        path = request.url.path
        method = request.method.upper()

        if path == "/auth/login" and method == "POST":
            origin = request.headers.get("origin")
            host = request.headers.get("host", "").lower()
            if origin:
                from urllib.parse import urlsplit
                if urlsplit(origin).netloc.lower() != host:
                    response = JSONResponse(status_code=403, content={"detail": "Cross-origin request rejected."})
                else:
                    response = await call_next(request)
            else:
                response = await call_next(request)
        elif path in INGEST_PATHS and method == "POST":
            supplied_device_key = request.headers.get("x-trawiq-sensor-key", "")
            if supplied_device_key:
                # The tenant dependency validates and resolves this key using the
                # same database session as the endpoint, then binds its sensor ID.
                request.state.sensor_key = supplied_device_key
                response = await call_next(request)
            else:
                expected = settings.ingest_api_key or ""
                supplied = request.headers.get("x-trawiq-ingest-key", "")
                if not expected or not secrets.compare_digest(supplied, expected):
                    response = JSONResponse(status_code=401, content={"detail": "Valid sensor credential required."})
                else:
                    request.state.tenant_id = 1
                    request.state.user_role = "legacy_ingest"
                    response = await call_next(request)
        elif path not in PUBLIC_PATHS and not (path.startswith("/api/v1/sensors/pairing/") and path.endswith("/poll") and method == "POST") and (
            path == "/dashboard" or path.startswith("/api/")
            or path in {"/auth/me", "/auth/logout", "/auth/activity", "/auth/customers", "/auth/users", "/auth/blocked-emails", "/docs", "/redoc", "/openapi.json"} or path.startswith("/auth/users/") or path.startswith("/auth/blocked-emails/")
        ):
            claims = verify_identity_session_token(request.cookies.get(SESSION_COOKIE_NAME, ""), settings)
            if not claims:
                if path == "/dashboard":
                    response = RedirectResponse("/", status_code=303)
                else:
                    response = JSONResponse(status_code=401, content={"detail": "Authentication required."})
            else:
                request.state.session_claims = claims
                request.state.tenant_id = int(claims["tenant_id"])
                request.state.user_role = claims["role"]
                request.state.user_id = claims["sub"]
                if claims.get("role") == "customer":
                    try:
                        customer_id = int(claims["sub"])
                    except (TypeError, ValueError):
                        customer_id = -1
                    with get_session_factory()() as auth_db:
                        customer = auth_db.get(TenantUser, customer_id)
                        customer_tenant = auth_db.get(Tenant, int(claims["tenant_id"]))
                        if not customer or not customer.is_active or not customer_tenant or not customer_tenant.is_active or customer.tenant_id != int(claims["tenant_id"]):
                            response = JSONResponse(status_code=401, content={"detail": "Customer account or workspace is inactive."})
                            response.delete_cookie(SESSION_COOKIE_NAME, path="/", httponly=True, secure=settings.app_env == "production", samesite="strict")
                            claims = None
                    if claims is None:
                        response.headers.setdefault("Cache-Control", "no-store")
                        response.headers.setdefault("X-Content-Type-Options", "nosniff")
                        response.headers.setdefault("X-Frame-Options", "DENY")
                        response.headers.setdefault("Referrer-Policy", "no-referrer")
                        response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
                        response.headers.setdefault("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; font-src 'self' https://cdn.jsdelivr.net data:; img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
                        if settings.app_env == "production":
                            response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
                        duration_ms = (time.perf_counter() - start) * 1000.0
                        logger.info("%s %s -> %s (%.2f ms)", method, path, response.status_code, duration_ms)
                        return response
                origin = request.headers.get("origin")
                host = request.headers.get("host", "").lower()
                if method in {"POST", "PUT", "PATCH", "DELETE"} and origin:
                    from urllib.parse import urlsplit
                    if urlsplit(origin).netloc.lower() != host:
                        response = JSONResponse(status_code=403, content={"detail": "Cross-origin request rejected."})
                    else:
                        response = await call_next(request)
                else:
                    response = await call_next(request)
        else:
            response = await call_next(request)

        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; font-src 'self' https://cdn.jsdelivr.net data:; img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
        )
        if settings.app_env == "production":
            response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        if path.startswith("/api/") or path.startswith("/auth/") or path in {"/dashboard", "/docs", "/redoc", "/openapi.json"}:
            response.headers["Cache-Control"] = "no-store"

        duration_ms = (time.perf_counter() - start) * 1000.0
        logger.info("%s %s -> %s (%.2f ms)", method, path, response.status_code, duration_ms)
        return response

    @application.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception):
        logger.exception("Unhandled error during %s %s", request.method, request.url.path)
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": "Internal server error."},
        )

    @application.get("/", include_in_schema=False)
    def login_page():
        """Serve the public login screen; dashboard content stays protected."""
        login_file = Path(__file__).resolve().parents[2] / "dashboard" / "login.html"
        return FileResponse(login_file)

    @application.get("/dashboard", include_in_schema=False)
    def dashboard_page():
        """Serve the SOC dashboard after middleware authentication."""
        dashboard_file = Path(__file__).resolve().parents[2] / "dashboard" / "index.html"
        return FileResponse(dashboard_file)

    application.include_router(auth_router)
    application.include_router(health_router)
    application.include_router(flows_router)
    application.include_router(detections_router)
    application.include_router(alerts_router)
    application.include_router(dashboard_router)
    application.include_router(sensors_router)
    application.include_router(enrollment_router)
    return application


app = create_app()
