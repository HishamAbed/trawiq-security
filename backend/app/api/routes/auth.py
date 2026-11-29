"""Browser login/logout endpoints for the TRAWIQ SOC console."""

import secrets
import time
from collections import defaultdict, deque
from threading import Lock
from pydantic import BaseModel, Field
from fastapi import APIRouter, HTTPException, Request, Response, status

from app.core.auth import SESSION_COOKIE_NAME, create_session_token
from app.core.config import Settings

router = APIRouter(prefix="/auth", tags=["Authentication"])
_LOGIN_ATTEMPTS: dict[str, deque[float]] = defaultdict(deque)
_LOGIN_LOCK = Lock()
_LOGIN_WINDOW_SECONDS = 900
_MAX_LOGIN_ATTEMPTS = 5


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=128)
    password: str = Field(min_length=1, max_length=1024)


class LoginResponse(BaseModel):
    authenticated: bool
    username: str


@router.post("/login", response_model=LoginResponse)
def login(payload: LoginRequest, request: Request, response: Response) -> LoginResponse:
    """Authenticate the configured SOC operator and issue a secure session cookie."""
    settings: Settings = request.app.state.settings
    if not settings.admin_username or not settings.admin_password or not settings.session_secret:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication is not configured. Set ADMIN_USERNAME, ADMIN_PASSWORD and SESSION_SECRET.",
        )
    client_ip = request.client.host if request.client else "unknown"
    now = time.monotonic()
    with _LOGIN_LOCK:
        attempts = _LOGIN_ATTEMPTS[client_ip]
        while attempts and now - attempts[0] > _LOGIN_WINDOW_SECONDS:
            attempts.popleft()
        if len(attempts) >= _MAX_LOGIN_ATTEMPTS:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many failed sign-in attempts. Try again in 15 minutes.",
            )

    username_ok = secrets.compare_digest(
        payload.username.encode("utf-8"), settings.admin_username.encode("utf-8")
    )
    password_ok = secrets.compare_digest(
        payload.password.encode("utf-8"), settings.admin_password.encode("utf-8")
    )
    if not (username_ok and password_ok):
        with _LOGIN_LOCK:
            _LOGIN_ATTEMPTS[client_ip].append(now)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password.",
        )
    with _LOGIN_LOCK:
        _LOGIN_ATTEMPTS.pop(client_ip, None)

    response.headers["Cache-Control"] = "no-store"
    token = create_session_token(settings.admin_username, settings)
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        max_age=settings.session_duration_seconds,
        httponly=True,
        secure=settings.app_env == "production",
        samesite="strict",
        path="/",
    )
    return LoginResponse(authenticated=True, username=settings.admin_username)


@router.get("/me")
def current_user(request: Request):
    """Return the authenticated operator identity."""
    settings: Settings = request.app.state.settings
    return {"authenticated": True, "username": settings.admin_username}


@router.post("/logout")
def logout(request: Request, response: Response):
    """Clear the browser session cookie."""
    settings: Settings = request.app.state.settings
    response.delete_cookie(
        key=SESSION_COOKIE_NAME,
        path="/",
        httponly=True,
        secure=settings.app_env == "production",
        samesite="strict",
    )
    return {"authenticated": False}
