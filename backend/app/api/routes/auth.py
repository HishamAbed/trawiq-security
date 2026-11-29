"""Browser login/logout endpoints for the TRAWIQ SOC console."""

import secrets
from pydantic import BaseModel, Field
from fastapi import APIRouter, HTTPException, Request, Response, status

from app.core.auth import SESSION_COOKIE_NAME, create_session_token
from app.core.config import Settings

router = APIRouter(prefix="/auth", tags=["Authentication"])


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
    username_ok = secrets.compare_digest(payload.username, settings.admin_username)
    password_ok = secrets.compare_digest(payload.password, settings.admin_password)
    if not (username_ok and password_ok):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password.",
        )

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
