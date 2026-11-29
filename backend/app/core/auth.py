"""Small, dependency-free signed-cookie authentication helpers."""

import base64
import hashlib
import hmac
import secrets
import time

from app.core.config import Settings

SESSION_COOKIE_NAME = "trawiq_session"


def _b64encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def _b64decode(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def create_session_token(username: str, settings: Settings, now: int | None = None) -> str:
    """Create an HMAC-SHA256 signed, expiring browser session token."""
    if not settings.session_secret:
        raise ValueError("SESSION_SECRET is not configured.")
    issued_at = int(time.time()) if now is None else int(now)
    payload = f"{username}|{issued_at + settings.session_duration_seconds}|{secrets.token_urlsafe(12)}"
    encoded = _b64encode(payload.encode("utf-8"))
    signature = hmac.new(
        settings.session_secret.encode("utf-8"), encoded.encode("ascii"), hashlib.sha256
    ).digest()
    return encoded + "." + _b64encode(signature)


def verify_session_token(token: str, settings: Settings, now: int | None = None) -> bool:
    """Validate token signature, configured user, and expiration."""
    if not token or not settings.session_secret or not settings.admin_username:
        return False
    try:
        encoded, supplied_signature = token.split(".", 1)
        expected_signature = hmac.new(
            settings.session_secret.encode("utf-8"), encoded.encode("ascii"), hashlib.sha256
        ).digest()
        if not hmac.compare_digest(_b64decode(supplied_signature), expected_signature):
            return False
        username, expires, nonce = _b64decode(encoded).decode("utf-8").split("|", 2)
        current = int(time.time()) if now is None else int(now)
        return (
            hmac.compare_digest(username.encode("utf-8"), settings.admin_username.encode("utf-8"))
            and bool(nonce)
            and int(expires) > current
        )
    except (ValueError, TypeError, UnicodeDecodeError):
        return False
