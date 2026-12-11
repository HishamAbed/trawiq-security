"""Identity primitives for customer passwords, sessions, and sensor credentials."""
import base64
import hashlib
import hmac
import json
import secrets
import time
from typing import Any

from app.core.config import Settings

SESSION_COOKIE_NAME = "trawiq_session"
_PASSWORD_ITERATIONS = 310_000


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, _PASSWORD_ITERATIONS)
    return "pbkdf2_sha256$%d$%s$%s" % (
        _PASSWORD_ITERATIONS,
        base64.urlsafe_b64encode(salt).decode("ascii"),
        base64.urlsafe_b64encode(digest).decode("ascii"),
    )


def verify_password(password: str, encoded: str) -> bool:
    try:
        scheme, iterations, salt_text, digest_text = encoded.split("$", 3)
        if scheme != "pbkdf2_sha256":
            return False
        salt = base64.urlsafe_b64decode(salt_text.encode("ascii"))
        expected = base64.urlsafe_b64decode(digest_text.encode("ascii"))
        actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, int(iterations))
        return hmac.compare_digest(actual, expected)
    except (ValueError, TypeError):
        return False


def hash_secret(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def create_identity_session_token(
    subject: str, tenant_id: int, role: str, settings: Settings, now: int | None = None,
    session_id: str | None = None,
) -> str:
    if not settings.session_secret:
        raise ValueError("SESSION_SECRET is not configured.")
    issued = int(time.time()) if now is None else int(now)
    payload = {
        "sub": subject,
        "tenant_id": int(tenant_id),
        "role": role,
        "exp": issued + settings.session_duration_seconds,
        "nonce": secrets.token_urlsafe(12),
    }
    if session_id:
        payload["sid"] = session_id
    encoded = base64.urlsafe_b64encode(
        json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    ).decode("ascii").rstrip("=")
    signature = hmac.new(
        settings.session_secret.encode("utf-8"), encoded.encode("ascii"), hashlib.sha256
    ).digest()
    return encoded + "." + base64.urlsafe_b64encode(signature).decode("ascii").rstrip("=")


def verify_identity_session_token(
    token: str, settings: Settings, now: int | None = None
) -> dict[str, Any] | None:
    if not token or not settings.session_secret:
        return None
    try:
        encoded, supplied = token.split(".", 1)
        expected = hmac.new(
            settings.session_secret.encode("utf-8"), encoded.encode("ascii"), hashlib.sha256
        ).digest()
        supplied_bytes = base64.urlsafe_b64decode(supplied + "=" * (-len(supplied) % 4))
        if not hmac.compare_digest(supplied_bytes, expected):
            return None
        raw = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
        claims = json.loads(raw.decode("utf-8"))
        current = int(time.time()) if now is None else int(now)
        if not claims.get("nonce") or int(claims.get("exp", 0)) <= current:
            return None
        if not claims.get("sub") or not isinstance(claims.get("tenant_id"), int):
            return None
        if claims.get("role") not in {"operator", "customer"}:
            return None
        return claims
    except (ValueError, TypeError, UnicodeDecodeError, json.JSONDecodeError):
        return None


def create_session_token(username: str, settings: Settings, now: int | None = None) -> str:
    """Backward-compatible operator session helper."""
    return create_identity_session_token(username, 1, "operator", settings, now)


def verify_session_token(token: str, settings: Settings, now: int | None = None) -> bool:
    """Backward-compatible operator-only session validation."""
    claims = verify_identity_session_token(token, settings, now)
    return bool(
        claims
        and claims["role"] == "operator"
        and hmac.compare_digest(str(claims["sub"]), str(settings.admin_username or ""))
    )
