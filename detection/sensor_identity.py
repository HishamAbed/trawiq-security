"""Stable per-machine identifier for the TRAWIQ sensor agent."""

from __future__ import annotations

import os
from pathlib import Path
from uuid import UUID, uuid4


def get_sensor_id() -> str:
    """Return an environment override or a UUID persisted in the user's app-data."""
    override = os.getenv("TRAWIQ_SENSOR_ID", "").strip()
    if override:
        if len(override) > 128:
            raise ValueError("TRAWIQ_SENSOR_ID must be 128 characters or fewer.")
        return override

    app_data = os.getenv("LOCALAPPDATA")
    base = Path(app_data) if app_data else Path.home() / ".local" / "share"
    identity_file = base / "TRAWIQ Security" / "sensor-id"

    try:
        existing = identity_file.read_text(encoding="utf-8").strip()
        if existing:
            return str(UUID(existing))
    except (OSError, ValueError):
        pass

    new_id = str(uuid4())
    try:
        identity_file.parent.mkdir(parents=True, exist_ok=True)
        temporary = identity_file.with_suffix(".tmp")
        temporary.write_text(new_id, encoding="utf-8")
        temporary.replace(identity_file)
    except OSError:
        # The sensor can still run, but a later launch may register a new ID
        # when the host profile is read-only.
        pass
    return new_id
