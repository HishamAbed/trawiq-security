"""Normalize, deduplicate, summarize, and export detection alerts."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Iterable

SEVERITY_ORDER = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
    "INFO": 4,
}


def _endpoint_to_text(value):
    if value is None:
        return None
    if isinstance(value, (tuple, list)):
        if len(value) == 2:
            return f"{value[0]}:{value[1]}"
        return ":".join(str(part) for part in value)
    return str(value)


def normalize_alert(alert: dict) -> dict:
    """Return an alert with a stable schema and JSON-friendly endpoints."""
    result = dict(alert)
    alert_type = str(result.get("type") or result.get("rule_id") or "UNKNOWN")
    result["type"] = alert_type
    result.setdefault("rule_id", alert_type)
    protocol = result.get("protocol")
    if not protocol or protocol == "UNKNOWN":
        if alert_type in {"SYN_FLOOD", "NULL_SCAN", "SYN_FIN", "SYN_RST", "FIN_RST", "XMAS_SCAN"}:
            protocol = "TCP"
        else:
            protocol = "UNKNOWN"
    result["protocol"] = protocol
    result["severity"] = str(result.get("severity", "LOW")).upper()
    result["source"] = _endpoint_to_text(
        result.get("source", result.get("src_ip"))
    )
    result["destination"] = _endpoint_to_text(
        result.get("destination", result.get("dst_ip"))
    )
    if "timestamp" in result:
        try:
            result["timestamp"] = float(result["timestamp"])
        except (TypeError, ValueError):
            result["timestamp"] = None
    result.setdefault("description", alert_type.replace("_", " ").title())
    result.setdefault("evidence", {})
    return result


class AlertManager:
    """In-memory alert collection with deterministic de-duplication."""

    def __init__(self, deduplication_seconds: float = 1.0):
        if deduplication_seconds <= 0:
            raise ValueError("deduplication_seconds must be greater than zero")
        self.deduplication_seconds = float(deduplication_seconds)
        self._alerts = []
        self._seen = set()

    def add_alert(self, alert: dict) -> bool:
        normalized = normalize_alert(alert)
        timestamp = normalized.get("timestamp")
        time_bucket = (
            int(timestamp // self.deduplication_seconds)
            if timestamp is not None else None
        )
        key = (
            normalized.get("protocol"),
            normalized.get("type"),
            normalized.get("source"),
            normalized.get("destination"),
            time_bucket,
        )
        if key in self._seen:
            return False
        self._seen.add(key)
        self._alerts.append(normalized)
        return True

    def add_many(self, alerts: Iterable[dict]) -> None:
        for alert in alerts:
            self.add_alert(alert)

    def get_alerts(self) -> list[dict]:
        return sorted(
            self._alerts,
            key=lambda item: (
                SEVERITY_ORDER.get(item.get("severity", "LOW"), 99),
                item.get("timestamp") if item.get("timestamp") is not None else 0,
                item.get("type", ""),
            ),
        )

    def summary(self) -> dict:
        by_severity = {name: 0 for name in SEVERITY_ORDER}
        by_protocol = {}
        by_type = {}
        for alert in self._alerts:
            severity = alert.get("severity", "LOW")
            by_severity[severity] = by_severity.get(severity, 0) + 1
            protocol = alert.get("protocol", "UNKNOWN")
            by_protocol[protocol] = by_protocol.get(protocol, 0) + 1
            alert_type = alert.get("type", "UNKNOWN")
            by_type[alert_type] = by_type.get(alert_type, 0) + 1
        return {
            "total": len(self._alerts),
            "by_severity": by_severity,
            "by_protocol": dict(sorted(by_protocol.items())),
            "by_type": dict(sorted(by_type.items())),
        }

    def save_json(self, output_path: str | Path) -> Path:
        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = {"summary": self.summary(), "alerts": self.get_alerts()}
        path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        return path
