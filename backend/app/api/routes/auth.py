"""Operator and tenant-customer authentication endpoints."""
import secrets
import time
import hashlib
import re
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import httpx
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
from app.db.models.password_reset import PasswordResetToken
from app.db.models.email_verification import EmailVerificationToken
from app.db.models.user_session import UserSession
from app.db.models.blocked_email import BlockedEmail
from app.services.identity import hash_password, verify_password

router = APIRouter(prefix="/auth", tags=["Authentication"])
_LOGIN_ATTEMPTS: dict[str, deque[float]] = defaultdict(deque)
_LOGIN_LOCK = Lock()
_LOGIN_WINDOW_SECONDS = 900
_MAX_LOGIN_ATTEMPTS = 5


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=80)
    account_type: str = Field(default="user", pattern=r"^(admin|user)$")
    password: str = Field(min_length=1, max_length=1024)


class LoginResponse(BaseModel):
    authenticated: bool
    username: str


class PublicRegistrationRequest(BaseModel):
    full_name: str = Field(min_length=2, max_length=160)
    username: str = Field(min_length=3, max_length=80, pattern=r"^[A-Za-z0-9_.-]+$")
    email: str = Field(min_length=3, max_length=320)
    password: str = Field(min_length=12, max_length=256)
    confirm_password: str = Field(min_length=12, max_length=256)


class EmailVerificationRequest(BaseModel):
    token: str = Field(min_length=20, max_length=256)


class BlockedEmailRequest(BaseModel):
    email: str = Field(min_length=3, max_length=320)
    reason: str | None = Field(default=None, max_length=1000)


class ForgotPasswordRequest(BaseModel):
    email: str = Field(min_length=3, max_length=320)


class ResetPasswordRequest(BaseModel):
    token: str = Field(min_length=20, max_length=256)
    password: str = Field(min_length=12, max_length=256)
    confirm_password: str = Field(min_length=12, max_length=256)


class CustomerCreateRequest(BaseModel):
    name: str = Field(min_length=2, max_length=160)
    username: str | None = Field(default=None, min_length=3, max_length=80, pattern=r"^[A-Za-z0-9_.-]+$")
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

    username = payload.username.strip()
    if payload.account_type == "admin":
        if not (settings.admin_username and settings.admin_password and secrets.compare_digest(username.encode(), settings.admin_username.encode()) and secrets.compare_digest(payload.password.encode(), settings.admin_password.encode())):
            with _LOGIN_LOCK:
                _LOGIN_ATTEMPTS[client_ip].append(now)
            raise HTTPException(status_code=401, detail="Invalid username or password.")
        token = create_identity_session_token(settings.admin_username, 1, "operator", settings)
        _set_session(response, token, settings)
        with _LOGIN_LOCK:
            _LOGIN_ATTEMPTS.pop(client_ip, None)
        return LoginResponse(authenticated=True, username=settings.admin_username)

    user = db.scalar(select(TenantUser).where(TenantUser.username == username))
    tenant = db.get(Tenant, user.tenant_id) if user else None
    if not user or not user.is_active or not tenant or not tenant.is_active or not verify_password(payload.password, user.password_hash):
        with _LOGIN_LOCK:
            _LOGIN_ATTEMPTS[client_ip].append(now)
        raise HTTPException(status_code=401, detail="Invalid username or password.")

    if not user.is_verified:
        raise HTTPException(status_code=403, detail="Please verify your email before signing in. Check your inbox for the activation link.")
    session_id = str(uuid4())
    session_now = datetime.now(timezone.utc)
    db.add(UserSession(
        id=session_id,
        tenant_user_id=user.id,
        tenant_id=user.tenant_id,
        username=user.username,
        email=user.email,
        full_name=tenant.name,
        ip_address=request.client.host if request.client else None,
        user_agent=request.headers.get("user-agent", "")[:512] or None,
        login_at=session_now,
        last_activity_at=session_now,
    ))
    db.commit()
    token = create_identity_session_token(str(user.id), user.tenant_id, "customer", settings, session_id=session_id)
    _set_session(response, token, settings)
    with _LOGIN_LOCK:
        _LOGIN_ATTEMPTS.pop(client_ip, None)
    return LoginResponse(authenticated=True, username=user.username)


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
    if not settings.resend_api_key:
        raise HTTPException(status_code=503, detail="Email verification is not configured. Please contact the site administrator.")
    full_name = payload.full_name.strip()
    email = payload.email.strip().lower()
    username = payload.username.strip()
    if payload.password != payload.confirm_password:
        raise HTTPException(status_code=422, detail="Passwords do not match.")
    if len(full_name) < 2:
        raise HTTPException(status_code=422, detail="Enter your full name.")
    if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]{2,}", email):
        raise HTTPException(status_code=422, detail="Enter a valid email address.")
    if db.scalar(select(BlockedEmail.id).where(BlockedEmail.email == email)):
        raise HTTPException(status_code=403, detail="This email address is blocked from registering.")
    if db.scalar(select(TenantUser.id).where(TenantUser.email == email)):
        raise HTTPException(status_code=409, detail="An account with this email already exists.")
    if db.scalar(select(TenantUser.id).where(TenantUser.username == username)):
        raise HTTPException(status_code=409, detail="This username is already taken. Choose another one.")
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
            username=username,
            password_hash=hash_password(payload.password),
            role="customer",
            is_active=True,
            is_verified=False,
        )
        db.add(user)
        db.commit()
        db.refresh(user)
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="An account with this email already exists.") from exc

    raw_token = secrets.token_urlsafe(32)
    db.add(EmailVerificationToken(tenant_user_id=user.id, token_hash=hashlib.sha256(raw_token.encode("utf-8")).hexdigest(), expires_at=datetime.now(timezone.utc) + timedelta(hours=24)))
    db.commit()
    verify_url = settings.public_app_url.rstrip("/") + "/?verify_token=" + raw_token
    try:
        result = httpx.post("https://api.resend.com/emails", headers={"Authorization": "Bearer " + settings.resend_api_key, "Content-Type": "application/json"}, json={
            "from": settings.password_reset_from_email, "to": [user.email], "subject": "Verify your TRAWIQ Security email",
            "html": f"<h2>Welcome to TRAWIQ Security</h2><p>Confirm your email to activate your account.</p><p><a href='{verify_url}'>Verify email</a></p><p>This link expires in 24 hours.</p>"
        }, timeout=12.0)
        result.raise_for_status()
    except httpx.HTTPError as exc:
        raise HTTPException(status_code=503, detail="Account created but verification email could not be sent. Use Resend verification or contact support.") from exc
    response.status_code = status.HTTP_201_CREATED
    return {"authenticated": False, "verification_required": True, "username": user.username, "message": "Account created. Check your email and verify it before signing in."}


@router.post("/verify-email")
def verify_email(payload: EmailVerificationRequest, db: Session = Depends(get_database_session)):
    token_hash = hashlib.sha256(payload.token.encode("utf-8")).hexdigest()
    record = db.scalar(select(EmailVerificationToken).where(EmailVerificationToken.token_hash == token_hash))
    now = datetime.now(timezone.utc)
    expires_at = record.expires_at if record else None
    if expires_at is not None and expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    if not record or record.used_at is not None or expires_at <= now:
        raise HTTPException(status_code=400, detail="This verification link is invalid or expired. Request a new one.")
    user = db.get(TenantUser, record.tenant_user_id)
    if not user or not user.is_active:
        raise HTTPException(status_code=400, detail="This verification link is invalid or expired.")
    user.is_verified = True
    record.used_at = now
    db.query(EmailVerificationToken).filter(EmailVerificationToken.tenant_user_id == user.id, EmailVerificationToken.used_at.is_(None)).update({"used_at": now}, synchronize_session=False)
    db.commit()
    return {"verified": True, "message": "Email verified. You can now sign in."}


@router.post("/resend-verification")
def resend_verification(payload: ForgotPasswordRequest, request: Request, db: Session = Depends(get_database_session)):
    settings: Settings = request.app.state.settings
    if not settings.resend_api_key:
        raise HTTPException(status_code=503, detail="Email verification is not configured.")
    email = payload.email.strip().lower()
    user = db.scalar(select(TenantUser).where(TenantUser.email == email, TenantUser.is_active.is_(True)))
    if user and not user.is_verified:
        raw_token = secrets.token_urlsafe(32)
        db.query(EmailVerificationToken).filter(EmailVerificationToken.tenant_user_id == user.id, EmailVerificationToken.used_at.is_(None)).delete(synchronize_session=False)
        db.add(EmailVerificationToken(tenant_user_id=user.id, token_hash=hashlib.sha256(raw_token.encode("utf-8")).hexdigest(), expires_at=datetime.now(timezone.utc) + timedelta(hours=24)))
        db.commit()
        verify_url = settings.public_app_url.rstrip("/") + "/?verify_token=" + raw_token
        try:
            result = httpx.post("https://api.resend.com/emails", headers={"Authorization": "Bearer " + settings.resend_api_key, "Content-Type": "application/json"}, json={
                "from": settings.password_reset_from_email, "to": [user.email], "subject": "Verify your TRAWIQ Security email",
                "html": f"<h2>Verify your TRAWIQ Security email</h2><p><a href='{verify_url}'>Verify email</a></p><p>This link expires in 24 hours.</p>"
            }, timeout=12.0)
            result.raise_for_status()
        except httpx.HTTPError as exc:
            raise HTTPException(status_code=503, detail="Unable to send verification email right now.") from exc
    return {"message": "If this address has a pending account, a verification email has been sent."}


@router.post("/forgot-password")
def forgot_password(payload: ForgotPasswordRequest, request: Request, db: Session = Depends(get_database_session)):
    """Send a short-lived, single-use password reset link without revealing account existence."""
    settings: Settings = request.app.state.settings
    if not settings.resend_api_key:
        raise HTTPException(status_code=503, detail="Password reset email is not configured yet.")
    email = payload.email.strip().lower()
    user = db.scalar(select(TenantUser).where(TenantUser.email == email, TenantUser.is_active.is_(True)))
    if user:
        raw_token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        now = datetime.now(timezone.utc)
        db.query(PasswordResetToken).filter(
            PasswordResetToken.tenant_user_id == user.id,
            PasswordResetToken.used_at.is_(None),
        ).delete(synchronize_session=False)
        db.add(PasswordResetToken(
            tenant_user_id=user.id,
            token_hash=token_hash,
            expires_at=now + timedelta(minutes=15),
        ))
        db.commit()
        reset_url = settings.public_app_url.rstrip("/") + "/?reset_token=" + raw_token
        try:
            result = httpx.post(
                "https://api.resend.com/emails",
                headers={"Authorization": "Bearer " + settings.resend_api_key, "Content-Type": "application/json"},
                json={
                    "from": settings.password_reset_from_email,
                    "to": [user.email],
                    "subject": "Reset your TRAWIQ Security password",
                    "html": (
                        "<div style='font-family:Arial,sans-serif;max-width:560px;margin:auto;color:#10243a'>"
                        "<h2>TRAWIQ Security password reset</h2>"
                        "<p>We received a request to reset your password.</p>"
                        f"<p><a href='{reset_url}' style='display:inline-block;padding:12px 20px;background:#16b6ff;color:#04182b;text-decoration:none;border-radius:8px;font-weight:bold'>Reset password</a></p>"
                        "<p>This link expires in 15 minutes and can be used once. If you did not request this, ignore this email.</p>"
                        "</div>"
                    ),
                },
                timeout=12.0,
            )
            result.raise_for_status()
        except httpx.HTTPError as exc:
            db.rollback()
            raise HTTPException(status_code=503, detail="Unable to send the reset email right now. Please try again later.") from exc
    return {"message": "If an active account exists for this email, a password reset link has been sent."}


@router.post("/reset-password")
def reset_password(payload: ResetPasswordRequest, db: Session = Depends(get_database_session)):
    """Replace a password using a valid, unexpired, single-use reset token."""
    if payload.password != payload.confirm_password:
        raise HTTPException(status_code=422, detail="Passwords do not match.")
    token_hash = hashlib.sha256(payload.token.encode("utf-8")).hexdigest()
    reset = db.scalar(select(PasswordResetToken).where(PasswordResetToken.token_hash == token_hash))
    now = datetime.now(timezone.utc)
    if not reset or reset.used_at is not None or reset.expires_at <= now:
        raise HTTPException(status_code=400, detail="This reset link is invalid or has expired. Request a new one.")
    user = db.get(TenantUser, reset.tenant_user_id)
    if not user or not user.is_active:
        raise HTTPException(status_code=400, detail="This reset link is invalid or has expired. Request a new one.")
    user.password_hash = hash_password(payload.password)
    reset.used_at = now
    db.query(PasswordResetToken).filter(
        PasswordResetToken.tenant_user_id == user.id,
        PasswordResetToken.used_at.is_(None),
    ).update({"used_at": now}, synchronize_session=False)
    db.commit()
    return {"message": "Password updated successfully. You can now sign in."}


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
                "is_verified": user.is_verified,
                "username": user.username,
                "created_at": user.created_at.isoformat() if user.created_at else None,
                "is_active": user.is_active,
                "blocked": db.scalar(select(BlockedEmail.id).where(BlockedEmail.email == user.email)) is not None,
            }
            for user, tenant in rows
        ],
    }



@router.get("/users/{user_id}")
def get_registered_user_details(user_id: int, request: Request, db: Session = Depends(get_database_session)):
    """Return a customer's profile and retained browser-session history to the operator."""
    if getattr(request.state, "user_role", None) != "operator":
        raise HTTPException(status_code=403, detail="Only the platform operator can view user activity.")
    user = db.get(TenantUser, user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")
    tenant = db.get(Tenant, user.tenant_id)
    sessions = db.scalars(
        select(UserSession).where(UserSession.tenant_user_id == user.id).order_by(UserSession.login_at.desc())
    ).all()
    now = datetime.now(timezone.utc)
    history = []
    total_seconds = 0
    active_sessions = 0
    for item in sessions:
        last_activity = item.last_activity_at
        login_at = item.login_at
        logout_at = item.logout_at
        if last_activity.tzinfo is None:
            last_activity = last_activity.replace(tzinfo=timezone.utc)
        if login_at.tzinfo is None:
            login_at = login_at.replace(tzinfo=timezone.utc)
        if logout_at is not None and logout_at.tzinfo is None:
            logout_at = logout_at.replace(tzinfo=timezone.utc)
        is_live = logout_at is None and (now - last_activity).total_seconds() <= 120
        ended_at = logout_at or (now if is_live else last_activity)
        duration = max(0, int((ended_at - login_at).total_seconds()))
        total_seconds += duration
        active_sessions += int(is_live)
        history.append({
            "session_id": item.id,
            "login_at": login_at.isoformat(),
            "last_activity_at": last_activity.isoformat(),
            "logout_at": logout_at.isoformat() if logout_at else None,
            "duration_seconds": duration,
            "status": "Active" if is_live else ("Logged out" if logout_at else "Disconnected / inactive"),
            "end_reason": item.end_reason,
            "ip_address": item.ip_address,
            "user_agent": item.user_agent,
        })
    block = db.scalar(select(BlockedEmail).where(BlockedEmail.email == user.email))
    return {
        "id": user.id,
        "full_name": tenant.name if tenant else "",
        "username": user.username,
        "email": user.email,
        "created_at": user.created_at.isoformat() if user.created_at else None,
        "is_verified": user.is_verified,
        "is_active": user.is_active,
        "is_blocked": block is not None,
        "total_logins": len(sessions),
        "active_sessions": active_sessions,
        "total_time_seconds": total_seconds,
        "last_login_at": sessions[0].login_at.isoformat() if sessions else None,
        "sessions": history,
    }


@router.get("/blocked-emails")
def list_blocked_emails(request: Request, db: Session = Depends(get_database_session)):
    if getattr(request.state, "user_role", None) != "operator":
        raise HTTPException(status_code=403, detail="Only the platform operator can view blocked emails.")
    rows = db.scalars(select(BlockedEmail).order_by(BlockedEmail.created_at.desc())).all()
    return {"total_blocked": len(rows), "blocked_emails": [{
        "id": row.id, "email": row.email, "reason": row.reason,
        "blocked_by": row.blocked_by, "created_at": row.created_at.isoformat() if row.created_at else None,
    } for row in rows]}


@router.post("/blocked-emails", status_code=201)
def block_email(payload: BlockedEmailRequest, request: Request, db: Session = Depends(get_database_session)):
    if getattr(request.state, "user_role", None) != "operator":
        raise HTTPException(status_code=403, detail="Only the platform operator can block emails.")
    email = payload.email.strip().lower()
    if not re.fullmatch(r"[^\\s@]+@[^\\s@]+\\.[^\\s@]{2,}", email):
        raise HTTPException(status_code=422, detail="Enter a valid email address.")
    existing = db.scalar(select(BlockedEmail).where(BlockedEmail.email == email))
    if existing:
        raise HTTPException(status_code=409, detail="This email address is already blocked.")
    user = db.scalar(select(TenantUser).where(TenantUser.email == email))
    was_active = bool(user and user.is_active)
    if user:
        user.is_active = False
        db.query(UserSession).filter(
            UserSession.tenant_user_id == user.id, UserSession.logout_at.is_(None)
        ).update({"logout_at": datetime.now(timezone.utc), "end_reason": "email_block"}, synchronize_session=False)
    block = BlockedEmail(
        email=email, reason=(payload.reason or "").strip() or None,
        blocked_by=str(getattr(request.state, "user_id", "operator")),
        deactivated_user_id=user.id if user else None,
        reactivate_on_unblock=was_active,
    )
    db.add(block)
    db.commit()
    db.refresh(block)
    return {"blocked": True, "id": block.id, "email": block.email, "existing_account_deactivated": bool(user)}


@router.delete("/blocked-emails/{block_id}")
def unblock_email(block_id: int, request: Request, db: Session = Depends(get_database_session)):
    if getattr(request.state, "user_role", None) != "operator":
        raise HTTPException(status_code=403, detail="Only the platform operator can unblock emails.")
    block = db.get(BlockedEmail, block_id)
    if not block:
        raise HTTPException(status_code=404, detail="Blocked email not found.")
    if block.reactivate_on_unblock and block.deactivated_user_id:
        user = db.get(TenantUser, block.deactivated_user_id)
        if user:
            user.is_active = True
    email = block.email
    db.delete(block)
    db.commit()
    return {"unblocked": True, "email": email}


@router.post("/activity")
def record_user_activity(request: Request, db: Session = Depends(get_database_session)):
    claims = getattr(request.state, "session_claims", None) or {}
    if claims.get("role") != "customer" or not claims.get("sid"):
        return {"recorded": False}
    session = db.get(UserSession, str(claims["sid"]))
    if session and session.logout_at is None:
        session.last_activity_at = datetime.now(timezone.utc)
        db.commit()
        return {"recorded": True}
    return {"recorded": False}


@router.delete("/users/{user_id}")
def delete_registered_user(user_id: int, request: Request, db: Session = Depends(get_database_session)):
    if getattr(request.state, "user_role", None) != "operator":
        raise HTTPException(status_code=403, detail="Only the platform operator can delete registered users.")
    user = db.get(TenantUser, user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")
    db.delete(user)
    db.commit()
    return {"deleted": True, "user_id": user_id, "message": "User login deleted. Existing tenant security data was retained."}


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
    username = (payload.username or ("customer_" + secrets.token_hex(4))).strip()
    if db.scalar(select(BlockedEmail.id).where(BlockedEmail.email == email)):
        raise HTTPException(status_code=403, detail="This email address is blocked from registration.")
    if db.scalar(select(TenantUser.id).where(TenantUser.username == username)):
        raise HTTPException(status_code=409, detail="Customer username already exists. Supply a unique username.")
    tenant = Tenant(name=payload.name.strip(), slug=payload.slug.strip().lower(), is_active=True)
    db.add(tenant)
    try:
        db.flush()
        user = TenantUser(
            tenant_id=tenant.id,
            email=email,
            username=username,
            password_hash=hash_password(payload.password),
            role="customer",
            is_active=True,
            is_verified=True,
        )
        db.add(user)
        db.commit()
        db.refresh(tenant)
        db.refresh(user)
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="Customer slug or account already exists.") from exc
    return {"tenant_id": tenant.id, "name": tenant.name, "slug": tenant.slug, "email": user.email, "username": user.username}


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
def logout(request: Request, response: Response, db: Session = Depends(get_database_session)):
    settings: Settings = request.app.state.settings
    claims = getattr(request.state, "session_claims", None) or {}
    if claims.get("role") == "customer" and claims.get("sid"):
        session = db.get(UserSession, str(claims["sid"]))
        if session and session.logout_at is None:
            session.logout_at = datetime.now(timezone.utc)
            session.last_activity_at = session.logout_at
            session.end_reason = "logout"
            db.commit()
    response.delete_cookie(
        key=SESSION_COOKIE_NAME,
        path="/",
        httponly=True,
        secure=settings.app_env == "production",
        samesite="strict",
    )
    return {"authenticated": False}
