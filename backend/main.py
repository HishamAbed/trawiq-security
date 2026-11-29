"""Entry point for running the TRAWIQ Security Backend with Uvicorn."""

import uvicorn

from app.core.config import get_settings
from app.main import app

__all__ = ["app"]


if __name__ == "__main__":
    settings = get_settings()
    uvicorn.run(
        "app.main:app",
        host="0.0.0.0",
        port=8000,
        reload=settings.debug,
    )
