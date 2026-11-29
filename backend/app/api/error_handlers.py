"""Shared database error classification for FastAPI route handlers.

## HTTP Status Code Classification
----------------------------------------------------------------------
Different database errors carry different semantics and must map to
different HTTP status codes so that callers can distinguish between
client-correctable problems (4xx) and infrastructure failures (5xx).

| Error type                                   | HTTP code | Meaning for caller              |
|----------------------------------------------|-----------|---------------------------------|
| Unique constraint violation (23505 / UNIQUE) | 409       | Identifier already exists       |
| Foreign key violation (23503)                | 422       | Referenced record doesn't exist |
| NOT NULL violation (23502)                   | 422       | Required field missing          |
| Other IntegrityError                         | 409       | Generic constraint violation    |
| OperationalError (conn failure, timeout)     | 503       | DB temporarily unavailable      |
| Other SQLAlchemyError                        | 500       | Unexpected internal DB error    |

Raw database error details are NEVER forwarded to the API client.
Full diagnostic information is logged at ERROR level for operator use.
"""

from __future__ import annotations

import logging

from sqlalchemy.exc import IntegrityError, OperationalError, SQLAlchemyError

logger = logging.getLogger("trawiq.backend.error_handlers")

# PostgreSQL error codes (pgcode attribute on the driver exception)
_PG_UNIQUE_VIOLATION = "23505"
_PG_FOREIGN_KEY_VIOLATION = "23503"
_PG_NOT_NULL_VIOLATION = "23502"


def _get_pgcode(exc: IntegrityError) -> str | None:
    """Extract the PostgreSQL error code from the driver exception, if present."""
    return getattr(getattr(exc, "orig", None), "pgcode", None)


def _orig_str(exc: SQLAlchemyError) -> str:
    """Return lowercase string representation of the underlying driver error."""
    return str(getattr(exc, "orig", "")).lower()


def classify_db_error(exc: SQLAlchemyError) -> tuple[int, str]:
    """Return ``(http_status_code, safe_client_message)`` for a SQLAlchemy error.

    The returned message is safe to send to API clients: it contains no raw
    SQL, table names, constraint names, or column details.

    The caller is responsible for logging diagnostic detail before calling
    this function.
    """
    if isinstance(exc, IntegrityError):
        pgcode = _get_pgcode(exc)
        orig = _orig_str(exc)

        # Unique constraint (most common deduplication scenario)
        if pgcode == _PG_UNIQUE_VIOLATION or "unique" in orig:
            return 409, "A record with this identifier already exists."

        # Foreign key violation — referenced record does not exist
        if pgcode == _PG_FOREIGN_KEY_VIOLATION or "foreign key" in orig:
            return 422, "A referenced record does not exist."

        # NOT NULL violation — required field missing or set to null
        if pgcode == _PG_NOT_NULL_VIOLATION or "not null" in orig or "notnull" in orig:
            return 422, "A required field is missing or null."

        # Generic / unknown integrity constraint
        return 409, "A data integrity constraint was violated."

    if isinstance(exc, OperationalError):
        # Connection failures, server-side timeouts, lock-wait timeouts, etc.
        return 503, "The database is temporarily unavailable. Please retry later."

    # Catch-all: unexpected SQLAlchemy error not covered above
    return 500, "An unexpected database error occurred."


def log_db_error(
    exc: SQLAlchemyError,
    *,
    context: str = "",
    logger: logging.Logger = logger,
) -> None:
    """Log the full diagnostic detail of a database error at ERROR level.

    Call this BEFORE calling ``classify_db_error`` and raising HTTPException so
    that the raw error is preserved in operator logs without leaking to clients.
    """
    msg = f"Database error{' in ' + context if context else ''}: {exc!r}"
    logger.error(msg, exc_info=True)
