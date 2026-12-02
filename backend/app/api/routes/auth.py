"""Operator and tenant-customer authentication endpoints."""
import secrets
import time
from collections import defaultdict, deque
from threading import Lock

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.deps import get_database_session
from app.core.auth import SESSION_COOKIE_NAME, create_identity_session_token
from app.core.config import Settings
from app.db.models.tenant import Tenant
from app.db.models.tenant_user import TenantUser
from app.services.identity import hash_password, verify_password

router = APIRouter(prefix="/auth", tags=["Authentication"])
_LOGIN_ATTEMPTS: dict[str, deque[float]] = defaultdict(deque)
_LOGIN_LOCK = Lock()
_LOGIN_WINDOW_SECONDS = 900
_MAX_LOGIN_ATTEMPTS = 5


class LoginRequest(BaseModel):
    username: str | None = Field(default=None, min_length=1, max_length=320)
    email: str | None = Field(default=None, min_length=3, max_length=320)
    password: str = Field(min_length=1, max_length=1024)


class LoginResponse(BaseModel):
    authenticated: bool
    username: str


class PublicRegistrationRequest(BaseModel):
    full_name: str = Field(min_length=2, max_length=160)
    email: str = Field(min_length=3, max_length=320)
    password: str = Field(min_length=12, max_length=256)
    confirm_password: str = Field(min_length=12, max_length=256)


class CustomerCreateRequest(BaseModel):
    name: str = Field(min_length=2, max_length=160)
    slug: str = Field(min_length=3, max_length=80, pattern=r"^[a-z0-9][a-z0-9-]*[a-z0-9]$")
    email: str = Field(min_length=3, max_length=320)
    password: str = Field(min_length=12, max_length=256)


def _set_session(response: Response, token: str, settings: Settings) -> None:
    response.headers["Cache-Control"] = "no-store"
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        max_age=settings.session_duration_seconds,
        httponly=True,
        secure=settings.app_env == "production",
        samesite="strict",
        path="/",
    )


@router.post("/login", response_model=LoginResponse)
def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_database_session),
) -> LoginResponse:
    """Authenticate either the configured operator or an active tenant user."""
    settings: Settings = request.app.state.settings
    if not settings.session_secret:
        raise HTTPException(status_code=503, detail="Authentication is not configured.")
    client_ip = request.client.host if request.client else "unknown"
    now = time.monotonic()
    with _LOGIN_LOCK:
        attempts = _LOGIN_ATTEMPTS[client_ip]
        while attempts and now - attempts[0] > _LOGIN_WINDOW_SECONDS:
            attempts.popleft()
        if len(attempts) >= _MAX_LOGIN_ATTEMPTS:
            raise HTTPException(status_code=429, detail="Too many failed sign-in attempts. Try again in 15 minutes.")

    username = (payload.username or payload.email or "").strip()
    if (
        settings.admin_username
        and settings.admin_password
        and secrets.compare_digest(username.encode(), settings.admin_username.encode())
        and secrets.compare_digest(payload.password.encode(), settings.admin_password.encode())
    ):
        token = create_identity_session_token(settings.admin_username, 1, "operator", settings)
        _set_session(response, token, settings)
        with _LOGIN_LOCK:
            _LOGIN_ATTEMPTS.pop(client_ip, None)
        return LoginResponse(authenticated=True, username=settings.admin_username)

    email = (payload.email or payload.username or "").strip().lower()
    user = db.scalar(select(TenantUser).where(TenantUser.email == email))
    tenant = db.get(Tenant, user.tenant_id) if user else None
    if not user or not user.is_active or not tenant or not tenant.is_active or not verify_password(payload.password, user.password_hash):
        with _LOGIN_LOCK:
            _LOGIN_ATTEMPTS[client_ip].append(now)
        raise HTTPException(status_code=401, detail="Invalid username or password.")

    token = create_identity_session_token(str(user.id), user.tenant_id, "customer", settings)
    _set_session(response, token, settings)
    with _LOGIN_LOCK:
        _LOGIN_ATTEMPTS.pop(client_ip, None)
    return LoginResponse(authenticated=True, username=user.email)


@router.post("/register", status_code=201)
def register_customer(
    payload: PublicRegistrationRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_database_session),
):
    """Public self-service registration; every public account is a customer."""

    settings: Settings = request.app.state.settings
    if not settings.session_secret:
        raise HTTPException(status_code=503, detail="Registration is not configured.")
    full_name = payload.full_name.strip()
    email = payload.email.strip().lower()
    if payload.password != payload.confirm_password:
        raise HTTPException(status_code=422, detail="Passwords do not match.")
    if len(full_name) < 2:
        raise HTTPException(status_code=422, detail="Enter your full name.")
    if db.scalar(select(TenantUser.id).where(TenantUser.email == email)):
        raise HTTPException(status_code=409, detail="An account with this email already exists.")
    tenant = Tenant(
        name=full_name,
        slug="user-" + secrets.token_hex(8),
        is_active=True,
    )
    db.add(tenant)
    try:
        db.flush()
        user = TenantUser(
            tenant_id=tenant.id,
            email=email,
            password_hash=hash_password(payload.password),
            role="customer",
            is_active=True,
        )
        db.add(user)
        db.commit()
        db.refresh(user)
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="An account with this email already exists.") from exc

    token = create_identity_session_token(str(user.id), user.tenant_id, "customer", settings)
    _set_session(response, token, settings)
    response.status_code = status.HTTP_201_CREATED
    return {"authenticated": True, "username": user.email, "role": "customer"}


@router.get("/users")
def list_registered_users(
    request: Request,
    db: Session = Depends(get_database_session),
):
    """Return the platform-wide user directory to the operator only."""
    if getattr(request.state, "user_role", None) != "operator":
        raise HTTPException(status_code=403, detail="Only the platform operator can view registered users.")
    rows = db.execute(
        select(TenantUser, Tenant)
        .join(Tenant, Tenant.id == TenantUser.tenant_id)
        .order_by(TenantUser.created_at.desc(), TenantUser.id.desc())
    ).all()
    return {
        "total_users": len(rows),
        "users": [
            {
                "id": user.id,
                "full_name": tenant.name,
                "email": user.email,
                "created_at": user.created_at.isoformat() if user.created_at else None,
            }
            for user, tenant in rows
        ],
    }


@router.post("/customers", status_code=201)
def create_customer(
    payload: CustomerCreateRequest,
    request: Request,
    db: Session = Depends(get_database_session),
):
    """Provision a customer workspace and its first login; operator only."""
    if getattr(request.state, "user_role", None) != "operator":
        raise HTTPException(status_code=403, detail="Only the platform operator can create customer accounts.")
    email = payload.email.strip().lower()
    tenant = Tenant(name=payload.name.strip(), slug=payload.slug.strip().lower(), is_active=True)
    db.add(tenant)
    try:
        db.flush()
        user = TenantUser(
            tenant_id=tenant.id,
            email=email,
            password_hash=hash_password(payload.password),
            role="customer",
            is_active=True,
        )
        db.add(user)
        db.commit()
        db.refresh(tenant)
        db.refresh(user)
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="Customer slug or account already exists.") from exc
    return {"tenant_id": tenant.id, "name": tenant.name, "slug": tenant.slug, "email": user.email}


@router.get("/me")
def current_user(request: Request):
    claims = getattr(request.state, "session_claims", None)
    if not claims:
        raise HTTPException(status_code=401, detail="Authentication required.")
    return {
        "authenticated": True,
        "username": claims["sub"],
        "tenant_id": claims["tenant_id"],
        "role": claims["role"],
    }


@router.post("/logout")
def logout(request: Request, response: Response):
    settings: Settings = request.app.state.settings
    response.delete_cookie(
        key=SESSION_COOKIE_NAME,
        path="/",
        httponly=True,
        secure=settings.app_env == "production",
        samesite="strict",
    )
    return {"authenticated": False}
