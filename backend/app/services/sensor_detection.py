"""Server-side detections derived from sensor packet-header telemetry.

The sensor is intentionally a collector/forwarder. This module is the authority
for classifying packet patterns and creating normalized rule events.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from hashlib import sha256
from typing import Any

from app.schemas.detection import RuleDetectionIn

SYN_WINDOW_SECONDS = 1.0
SYN_THRESHOLD = 30
INCOMPLETE_RATIO_THRESHOLD = 0.50
HANDSHAKE_GRACE_SECONDS = 0.25


def _timestamp(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        result = value
    elif isinstance(value, str):
        try:
            result = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    else:
        return None
    if result.tzinfo is None:
        result = result.replace(tzinfo=timezone.utc)
    return result.astimezone(timezone.utc)


def _packet_parts(packet: dict) -> tuple[str | None, str | None, int | None, int | None, str, int | None, int | None, datetime | None]:
    layers = packet.get("layers") if isinstance(packet.get("layers"), dict) else {}
    transport = layers.get("transport") if isinstance(layers.get("transport"), dict) else {}
    flags = str(transport.get("flags") or "").upper()
    seq = transport.get("sequence_number")
    ack = transport.get("acknowledgment_number")
    try:
        seq = int(seq) if seq is not None else None
        ack = int(ack) if ack is not None else None
    except (TypeError, ValueError):
        seq = ack = None
    return (
        packet.get("src_ip"), packet.get("dst_ip"),
        packet.get("src_port"), packet.get("dst_port"),
        flags, seq, ack, _timestamp(packet.get("timestamp")),
    )


def build_sensor_syn_flood_events(sensor_id: str, packets: list[dict]) -> list[RuleDetectionIn]:
    """Classify SYN bursts from decoded TCP headers and emit deduplicated events."""
    decoded = []
    for packet in packets:
        if not isinstance(packet, dict) or str(packet.get("protocol", "")).upper() != "TCP":
            continue
        src, dst, sport, dport, flags, seq, ack, stamp = _packet_parts(packet)
        if not src or not dst or stamp is None or not flags:
            continue
        decoded.append({
            "src": src, "dst": dst, "sport": sport, "dport": dport,
            "flags": flags, "seq": seq, "ack": ack, "time": stamp,
        })

    decoded.sort(key=lambda item: item["time"])
    if not decoded:
        return []

    events: list[RuleDetectionIn] = []
    emitted: set[str] = set()
    destinations = {item["dst"] for item in decoded}

    for latest in decoded:
        dst_ip = latest["dst"]
        if dst_ip not in destinations:
            continue
        window_start = latest["time"] - timedelta(seconds=SYN_WINDOW_SECONDS)
        window = [
            item for item in decoded
            if item["dst"] == dst_ip and window_start <= item["time"] <= latest["time"]
        ]
        attempts_by_key: dict[tuple, dict] = {}
        for item in window:
            flags = item["flags"]
            if "S" in flags and "A" not in flags:
                key = (item["src"], item["sport"], item["dst"], item["dport"], item["seq"])
                attempts_by_key.setdefault(key, item)

        if len(attempts_by_key) < SYN_THRESHOLD:
            continue

        mature = [
            (key, syn) for key, syn in attempts_by_key.items()
            if (latest["time"] - syn["time"]).total_seconds() >= HANDSHAKE_GRACE_SECONDS
        ]
        if len(mature) < SYN_THRESHOLD:
            continue

        incomplete = 0
        for key, syn in mature:
            synack = None
            for response in window:
                if (
                    "S" in response["flags"] and "A" in response["flags"]
                    and response["src"] == syn["dst"] and response["dst"] == syn["src"]
                    and response["sport"] == syn["dport"] and response["dport"] == syn["sport"]
                    and syn["seq"] is not None and response["ack"] == ((syn["seq"] + 1) % (2**32))
                ):
                    synack = response
                    break
            completed = False
            if synack is not None and synack["seq"] is not None:
                for final_ack in window:
                    if (
                        "A" in final_ack["flags"] and "S" not in final_ack["flags"]
                        and final_ack["src"] == syn["src"] and final_ack["dst"] == syn["dst"]
                        and final_ack["sport"] == syn["sport"] and final_ack["dport"] == syn["dport"]
                        and final_ack["ack"] == ((synack["seq"] + 1) % (2**32))
                    ):
                        completed = True
                        break
            if not completed:
                incomplete += 1

        ratio = incomplete / len(mature)
        if ratio < INCOMPLETE_RATIO_THRESHOLD:
            continue

        bucket = int(latest["time"].timestamp())
        identity = f"{sensor_id}|TCP_SYN_FLOOD|{dst_ip}|{bucket}"
        external_id = "sensor-rule-" + sha256(identity.encode()).hexdigest()[:48]
        if external_id in emitted:
            continue
        emitted.add(external_id)

        sample = mature[0][1]
        events.append(RuleDetectionIn(
            external_event_id=external_id,
            rule_id="TCP_SYN_FLOOD",
            rule_name="TCP SYN Flood",
            attack_type="TCP SYN Flood",
            severity="high",
            classification_result="rule_match",
            is_attack=True,
            detected_at=latest["time"],
            src_ip=sample["src"],
            dst_ip=dst_ip,
            src_port=sample["sport"],
            dst_port=sample["dport"],
            protocol="TCP",
            description=(
                f"TRAWIQ backend detected {len(attempts_by_key)} initial TCP SYN "
                f"attempts within {SYN_WINDOW_SECONDS:g} second(s); "
                f"{ratio:.0%} of mature attempts did not complete the handshake."
            ),
            recommended_action=(
                "Validate the traffic source and target, review firewall/rate-limit "
                "controls, and investigate the affected host before taking containment action."
            ),
            evidence={
                "detector": "trawiq_backend_packet_telemetry",
                "sensor_id": sensor_id,
                "syn_attempts": len(attempts_by_key),
                "mature_attempts": len(mature),
                "incomplete_handshakes": incomplete,
                "incomplete_ratio": round(ratio, 4),
                "window_seconds": SYN_WINDOW_SECONDS,
                "threshold": SYN_THRESHOLD,
                "handshake_grace_seconds": HANDSHAKE_GRACE_SECONDS,
            },
        ))

    return events
