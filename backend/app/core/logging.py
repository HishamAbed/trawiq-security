"""Structured logging setup for TRAWIQ Security Backend."""

import logging
import sys


def configure_logging(level: str = "INFO") -> None:
    """Configure root and application loggers without exposing sensitive data."""
    numeric_level = getattr(logging, level.upper(), logging.INFO)
    logging.basicConfig(
        level=numeric_level,
        format="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%SZ",
        stream=sys.stdout,
        force=True,
    )
    # Reduce noisy SQL/HTTP client logs unless explicitly in DEBUG
    if numeric_level > logging.DEBUG:
        logging.getLogger("sqlalchemy.engine").setLevel(logging.WARNING)
        logging.getLogger("uvicorn.access").setLevel(logging.INFO)
