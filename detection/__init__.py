"""TRAWIQ Security - Member 3 detection package."""

__all__ = ["run_detection"]


def run_detection(*args, **kwargs):
    """Lazy import avoids loading the engine when a single analyzer is used."""
    from detection.detector import run_detection as _run_detection
    return _run_detection(*args, **kwargs)
