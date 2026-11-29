"""Shared schema enums and validation helpers."""

from datetime import datetime, timezone
from enum import Enum
import ipaddress


class SeverityLevel(str, Enum):
    """Supported alert and detection severity levels."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"
    UNKNOWN = "unknown"


class AlertStatus(str, Enum):
    """Supported alert lifecycle statuses."""

    NEW = "new"
    INVESTIGATING = "investigating"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"


class DetectionSource(str, Enum):
    """Supported detection event sources."""

    RULES = "rules"
    ML = "ml"


def validate_ip_address(value: str) -> str:
    """Validate an IPv4 or IPv6 address and return its canonical string."""
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError as exc:
        raise ValueError(f"Invalid IP address: {value!r}") from exc


def ensure_utc_datetime(value: datetime) -> datetime:
    """Normalize a datetime to timezone-aware UTC."""
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)
