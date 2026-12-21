"""Sensor heartbeat and operator-controlled network-interface selection."""

from datetime import timedelta, timezone
import logging

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.api.deps import get_alert_engine, get_current_tenant_id, get_database_session
from app.db.base import utc_now
from app.db.models.sensor import Sensor
from app.services.alert_engine import AlertEngine
from app.services.ingestion import ingest_rule_detections
from app.services.sensor_detection import build_sensor_syn_flood_events
from app.schemas.sensor import (
    SensorHeartbeatRequest,
    SensorHeartbeatResponse,
    SensorInterfaceSelectionRequest,
    SensorListResponse,
    SensorOut,
)

router = APIRouter(prefix="/api/v1/sensors", tags=["Sensors"])
logger = logging.getLogger("trawiq.backend.sensor_detection")
SENSOR_ONLINE_WINDOW = timedelta(seconds=30)
# Detection keeps up to 1000 packet headers per sensor (about 1 KB each), but the
# dashboard polls this resource every two seconds and shows at most 50 rows.
# Returning the full window would exceed the host response limit with a few sensors.
DASHBOARD_PACKET_LIMIT = 100


def _available_interfaces(sensor: Sensor) -> dict[str, dict]:
    """Index interfaces that the agent reported as capture-capable."""
    return {
        item["name"]: item
        for item in (sensor.interfaces or [])
        if item.get("name") and item.get("can_capture", True)
    }


def _sensor_out(sensor: Sensor) -> SensorOut:
    """Serialize a sensor with only the newest packet headers the dashboard needs."""
    result = SensorOut.model_validate(sensor)
    result.recent_packets = result.recent_packets[-DASHBOARD_PACKET_LIMIT:]
    return result


@router.post(
    "/heartbeat",
    response_model=SensorHeartbeatResponse,
    status_code=status.HTTP_200_OK,
)
def sensor_heartbeat(
    payload: SensorHeartbeatRequest,
    request: Request,
    db: Session = Depends(get_database_session),
    alert_engine: AlertEngine = Depends(get_alert_engine),
    tenant_id: int = Depends(get_current_tenant_id),
) -> SensorHeartbeatResponse:
    """Register or refresh one sensor and return its requested capture adapter."""
    authenticated_sensor_id = getattr(request.state, "sensor_id", None)
    if authenticated_sensor_id and authenticated_sensor_id != payload.sensor_id:
        raise HTTPException(status_code=403, detail="Sensor credential does not match the supplied sensor ID.")
    interfaces = [item.model_dump() for item in payload.interfaces]
    available_names = {
        item["name"] for item in interfaces if item.get("can_capture", True)
    }
    if payload.active_interface not in available_names:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="The active interface must be present and capture-capable.",
        )

    now = utc_now()
    sensor = db.scalar(select(Sensor).where(Sensor.sensor_id == payload.sensor_id, Sensor.tenant_id == tenant_id))
    if sensor is None:
        sensor = Sensor(
            tenant_id=tenant_id,
            sensor_id=payload.sensor_id,
            hostname=payload.hostname,
            interfaces=interfaces,
            active_interface=payload.active_interface,
            requested_interface=payload.active_interface,
            agent_version=payload.agent_version,
            last_seen=now,
            capture_state=payload.capture_state,
            packet_count=payload.packet_count,
            byte_count=payload.byte_count,
            packets_per_second=payload.packets_per_second,
            bytes_per_second=payload.bytes_per_second,
            last_packet_at=payload.last_packet_at,
            recent_packets=[
                item.model_dump(mode="json") for item in payload.recent_packets
            ],
            created_at=now,
            updated_at=now,
        )
        db.add(sensor)
    else:
        sensor.hostname = payload.hostname
        sensor.interfaces = interfaces
        sensor.active_interface = payload.active_interface
        sensor.agent_version = payload.agent_version
        sensor.last_seen = now
        sensor.updated_at = now
        sensor.capture_state = payload.capture_state
        sensor.packet_count = payload.packet_count
        sensor.byte_count = payload.byte_count
        sensor.packets_per_second = payload.packets_per_second
        sensor.bytes_per_second = payload.bytes_per_second
        if payload.last_packet_at is not None:
            sensor.last_packet_at = payload.last_packet_at
        if payload.recent_packets:
            new_packets = [item.model_dump(mode="json") for item in payload.recent_packets]
            sensor.recent_packets = ((sensor.recent_packets or []) + new_packets)[-1000:]
        if sensor.requested_interface not in available_names:
            sensor.requested_interface = payload.active_interface

    try:
        db.commit()
        db.refresh(sensor)
    except SQLAlchemyError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Could not persist sensor heartbeat.",
        ) from exc

    # Packet capture is deliberately passive in the agent. TRAWIQ Security
    # classifies the accumulated header telemetry and owns alert creation.
    try:
        rule_events = build_sensor_syn_flood_events(
            sensor.sensor_id,
            sensor.recent_packets or [],
            evaluation_time=now,
        )
        if rule_events:
            ingest_rule_detections(db, rule_events, alert_engine, tenant_id)
    except Exception:
        db.rollback()
        logger.exception("Backend packet-telemetry detection failed for sensor %s", sensor.sensor_id)

    return SensorHeartbeatResponse(
        sensor_id=sensor.sensor_id,
        active_interface=sensor.active_interface,
        requested_interface=sensor.requested_interface,
    )


@router.get("", response_model=SensorListResponse)
def list_sensors(
    db: Session = Depends(get_database_session),
    tenant_id: int = Depends(get_current_tenant_id),
) -> SensorListResponse:
    """List sensors for an authenticated SOC operator."""
    rows = db.scalars(select(Sensor).where(Sensor.tenant_id == tenant_id).order_by(Sensor.last_seen.desc())).all()
    return SensorListResponse(
        items=[_sensor_out(sensor) for sensor in rows]
    )


@router.patch(
    "/{sensor_id}/interface",
    response_model=SensorOut,
)
def request_sensor_interface(
    sensor_id: str,
    payload: SensorInterfaceSelectionRequest,
    db: Session = Depends(get_database_session),
    tenant_id: int = Depends(get_current_tenant_id),
) -> SensorOut:
    """Request a different interface; the agent applies it on its next heartbeat."""
    sensor = db.scalar(select(Sensor).where(Sensor.sensor_id == sensor_id, Sensor.tenant_id == tenant_id))
    if sensor is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Sensor was not found. Start the sensor agent first.",
        )

    last_seen = sensor.last_seen
    if last_seen.tzinfo is None:
        # SQLite strips timezone metadata from DateTime values; timestamps are
        # written in UTC, so restore UTC before comparing with utc_now().
        last_seen = last_seen.replace(tzinfo=timezone.utc)
    if utc_now() - last_seen > SENSOR_ONLINE_WINDOW:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Sensor is offline. Start the sensor agent and wait for a fresh heartbeat before changing its interface.",
        )

    selected = _available_interfaces(sensor).get(payload.interface_name)
    if selected is None:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="The selected interface is not available for packet capture on this sensor.",
        )

    sensor.requested_interface = payload.interface_name
    sensor.updated_at = utc_now()
    try:
        db.commit()
        db.refresh(sensor)
    except SQLAlchemyError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Could not save the interface selection.",
        ) from exc

    return _sensor_out(sensor)
