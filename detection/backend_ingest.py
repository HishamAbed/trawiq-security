"""Optional bridge from live flow predictions to the TRAWIQ backend.

The bridge records telemetry and ML predictions. It deliberately does not
promote an unverified non-BENIGN prediction to a confirmed attack alert.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
import socket
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen
from urllib.parse import urlsplit
from uuid import uuid4

from detection.sensor_identity import get_sensor_id


def _utc_iso(timestamp: float) -> str:
    return (
        datetime.fromtimestamp(float(timestamp), tz=timezone.utc)
        .isoformat()
        .replace("+00:00", "Z")
    )


class BackendIngestClient:
    """Send completed live flows and their V4 predictions to FastAPI."""

    def __init__(self, base_url: str, timeout: float = 3.0, api_key: str | None = None, sensor_key: str | None = None) -> None:
        cleaned = base_url.strip().rstrip("/")
        parsed = urlsplit(cleaned)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError("Backend URL must be a valid http:// or https:// URL")
        if parsed.scheme == "http" and parsed.hostname not in {"127.0.0.1", "localhost", "::1"}:
            raise ValueError("Use HTTPS for remote backend URLs so the sensor API key is not sent in clear text.")
        self.base_url = cleaned
        self.timeout = timeout
        self.api_key = api_key or os.getenv("TRAWIQ_INGEST_API_KEY", "").strip()
        self.sensor_key = sensor_key or os.getenv("TRAWIQ_SENSOR_KEY", "").strip()
        self.sensor_id = get_sensor_id()
        self.hostname = socket.gethostname()[:255] or "unknown-host"
        if not self.api_key and not self.sensor_key:
            raise ValueError("Set TRAWIQ_SENSOR_KEY (paired sensor credential) or TRAWIQ_INGEST_API_KEY before enabling backend ingestion.")

    @staticmethod
    def build_payloads(flow: dict, prediction: dict) -> tuple[dict, dict]:
        """Build API payloads without performing network I/O."""
        external_flow_id = flow.get("external_flow_id") or (
            "trawiq-live-" + uuid4().hex
        )
        flow["external_flow_id"] = external_flow_id

        first_seen = _utc_iso(flow["start_time"])
        last_seen = _utc_iso(flow["last_seen"])
        packet_lengths = (
            list(flow.get("fwd_ip_packet_lengths", []))
            + list(flow.get("bwd_ip_packet_lengths", []))
        )
        byte_count = (
            sum(int(value) for value in packet_lengths)
            if packet_lengths
            else int(flow.get("fwd_bytes", 0))
            + int(flow.get("bwd_bytes", 0))
        )
        packet_count = int(flow.get("fwd_packets", 0)) + int(
            flow.get("bwd_packets", 0)
        )

        flow_payload = {
            "flows": [
                {
                    "external_flow_id": external_flow_id,
                    "src_ip": flow["src_ip"],
                    "dst_ip": flow["dst_ip"],
                    "src_port": int(flow["src_port"]),
                    "dst_port": int(flow["dst_port"]),
                    "protocol": flow["protocol"],
                    "first_seen": first_seen,
                    "last_seen": last_seen,
                    "packet_count": packet_count,
                    "byte_count": byte_count,
                    "metadata": {
                        "capture_source": "live",
                        "capture_interface": flow.get("capture_interface"),
                        "ip_version": flow.get("version"),
                        "close_reason": flow.get("close_reason"),
                        "forward_packets": int(flow.get("fwd_packets", 0)),
                        "backward_packets": int(flow.get("bwd_packets", 0)),
                    },
                }
            ]
        }

        predicted_label = str(prediction["predicted_label"])
        is_benign = predicted_label.upper() == "BENIGN"
        confidence = prediction.get("confidence")
        confidence = (
            float(confidence) if confidence is not None else None
        )
        probabilities = prediction.get("probabilities", {})

        detection_payload = {
            "events": [
                {
                    "external_event_id": "trawiq-ml-" + uuid4().hex,
                    "external_flow_id": external_flow_id,
                    "model_name": "TRAWIQ-SGD",
                    "model_version": str(
                        prediction.get("model_version", "V4")
                    ),
                    "predicted_class": predicted_label,
                    "attack_type": None if is_benign else predicted_label,
                    "classification_result": (
                        "benign" if is_benign else "unconfirmed_prediction"
                    ),
                    # Non-BENIGN predictions remain unconfirmed. The backend's
                    # default policy stores them without creating an alert.
                    "is_attack": False if is_benign else None,
                    "confidence_score": confidence,
                    "detected_at": last_seen,
                    "description": (
                        "Experimental live ML prediction. This result is an "
                        "investigation indicator, not proof of compromise."
                    ),
                    "recommended_action": (
                        "Review the flow and corroborate this prediction with "
                        "protocol rules and host/network telemetry. Do not "
                        "block traffic based on this prediction alone."
                    ),
                    "evidence": {
                        "probabilities": probabilities,
                        "decision_margin": prediction.get("decision_margin"),
                        "flow_close_reason": flow.get("close_reason"),
                        "packet_count": packet_count,
                        "byte_count": byte_count,
                        "prediction_status": (
                            "benign" if is_benign else "unconfirmed"
                        ),
                    },
                    "src_ip": flow["src_ip"],
                    "dst_ip": flow["dst_ip"],
                    "src_port": int(flow["src_port"]),
                    "dst_port": int(flow["dst_port"]),
                    "protocol": flow["protocol"],
                }
            ]
        }
        return flow_payload, detection_payload

    def _post(self, path: str, payload: dict) -> dict:
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        request = Request(
            self.base_url + path,
            data=body,
            headers={
                "Content-Type": "application/json",
                ("X-TRAWIQ-SENSOR-KEY" if self.sensor_key else "X-TRAWIQ-INGEST-KEY"): (
                    self.sensor_key or self.api_key
                ),
            },
            method="POST",
        )
        try:
            with urlopen(request, timeout=self.timeout) as response:
                raw = response.read().decode("utf-8")
        except HTTPError as error:
            detail = error.read().decode("utf-8", errors="replace")
            raise RuntimeError(
                f"Backend returned HTTP {error.code}: {detail}"
            ) from error
        except (URLError, TimeoutError) as error:
            raise RuntimeError(f"Backend is unavailable: {error}") from error
        return json.loads(raw) if raw else {}

    def send_sensor_heartbeat(
        self,
        interfaces: list[dict],
        active_interface: str,
        agent_version: str = "0.3.0",
        telemetry: dict | None = None,
    ) -> dict:
        """Report adapter inventory and actual capture counters/header events."""
        metrics = telemetry or {}
        return self._post(
            "/api/v1/sensors/heartbeat",
            {
                "sensor_id": self.sensor_id,
                "hostname": self.hostname,
                "interfaces": interfaces,
                "active_interface": active_interface,
                "agent_version": agent_version,
                "capture_state": metrics.get("capture_state", "starting"),
                "packet_count": int(metrics.get("packet_count", 0)),
                "byte_count": int(metrics.get("byte_count", 0)),
                "packets_per_second": float(metrics.get("packets_per_second", 0)),
                "bytes_per_second": float(metrics.get("bytes_per_second", 0)),
                "last_packet_at": metrics.get("last_packet_at"),
                "recent_packets": list(metrics.get("recent_packets", []))[-100:],
            },
        )

    def ingest_completed_flow(self, flow: dict, prediction: dict) -> dict:
        """Persist one flow, then persist its associated V4 prediction."""
        flow_payload, detection_payload = self.build_payloads(flow, prediction)
        flow_result = self._post("/api/v1/flows", flow_payload)
        detection_result = self._post(
            "/api/v1/detections/ml", detection_payload
        )
        return {
            "flow": flow_result,
            "detection": detection_result,
            "external_flow_id": flow["external_flow_id"],
        }


    def ingest_rule_detection(self, alert: dict) -> dict:
        """Persist a confirmed live protocol-rule match and create a SOC alert."""
        timestamp = float(alert["timestamp"])
        detected_at = _utc_iso(timestamp)
        event = {
            "external_event_id": str(alert["external_event_id"]),
            "rule_id": str(alert["rule_id"]),
            "rule_name": str(alert["rule_name"]),
            "attack_type": str(alert["attack_type"]),
            "severity": str(alert["severity"]).lower(),
            "classification_result": "rule_match",
            "is_attack": True,
            "detected_at": detected_at,
            "src_ip": alert["src_ip"],
            "dst_ip": alert["dst_ip"],
            "src_port": int(alert["src_port"]),
            "dst_port": int(alert["dst_port"]),
            "protocol": "TCP",
            "description": str(alert["description"]),
            "recommended_action": (
                "Investigate the source and destination, validate the traffic "
                "against firewall and host telemetry, and apply containment only "
                "after confirming the affected service."
            ),
            "evidence": dict(alert["evidence"]),
        }
        return self._post("/api/v1/detections/rules", {"events": [event]})
