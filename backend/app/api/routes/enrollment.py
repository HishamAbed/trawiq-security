"""Customer-issued, single-use sensor enrollment and per-device credentials."""
from datetime import timedelta, timezone
import secrets

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import delete, select, update
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.api.deps import get_current_tenant_id, get_database_session
from app.db.base import utc_now
from app.db.models.sensor import Sensor
from app.db.models.sensor_credential import SensorCredential
from app.db.models.sensor_enrollment import SensorEnrollmentToken
from app.db.models.sensor_pairing import SensorPairingSession
from app.db.models.tenant import Tenant
from app.services.identity import hash_secret

router = APIRouter(prefix="/api/v1/sensors", tags=["Sensor Enrollment"])

def _pairing_expired(pairing: SensorPairingSession) -> bool:
    expires_at = pairing.expires_at
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    return expires_at <= utc_now()



class EnrollmentCodeRequest(BaseModel):
    expires_in_minutes: int = Field(default=15, ge=5, le=60)


class SensorEnrollRequest(BaseModel):
    enrollment_code: str = Field(min_length=20, max_length=256)
    sensor_id: str = Field(min_length=1, max_length=128)
    hostname: str = Field(min_length=1, max_length=255)


@router.post("/enrollment-codes", status_code=status.HTTP_201_CREATED)
def create_enrollment_code(
    payload: EnrollmentCodeRequest,
    request: Request,
    db: Session = Depends(get_database_session),
    tenant_id: int = Depends(get_current_tenant_id),
):
    """Issue a short-lived, single-use enrollment code for the signed-in tenant."""
    if getattr(request.state, "user_role", None) not in {"customer", "operator"}:
        raise HTTPException(status_code=403, detail="Customer login required.")
    tenant = db.get(Tenant, tenant_id)
    if not tenant or not tenant.is_active:
        raise HTTPException(status_code=403, detail="Customer workspace is inactive.")
    raw_code = secrets.token_urlsafe(32)
    db.add(SensorEnrollmentToken(
        tenant_id=tenant_id,
        token_hash=hash_secret(raw_code),
        expires_at=utc_now() + timedelta(minutes=payload.expires_in_minutes),
    ))
    db.commit()
    return {"enrollment_code": raw_code, "expires_in_minutes": payload.expires_in_minutes}


@router.post("/enroll", status_code=status.HTTP_201_CREATED)
def enroll_sensor(
    payload: SensorEnrollRequest,
    db: Session = Depends(get_database_session),
):
    """Consume a one-time code and issue a unique credential for one sensor."""
    token = db.scalar(select(SensorEnrollmentToken).where(
        SensorEnrollmentToken.token_hash == hash_secret(payload.enrollment_code),
        SensorEnrollmentToken.consumed_at.is_(None),
    ))
    now = utc_now()
    if token is None:
        raise HTTPException(status_code=401, detail="Invalid or already used enrollment code.")
    expiry = token.expires_at
    if expiry.tzinfo is None:
        expiry = expiry.replace(tzinfo=timezone.utc)
    if expiry <= now:
        raise HTTPException(status_code=401, detail="Enrollment code has expired.")
    tenant = db.get(Tenant, token.tenant_id)
    if tenant is None or not tenant.is_active:
        raise HTTPException(status_code=401, detail="Customer workspace is unavailable.")
    existing_sensor = db.get(Sensor, payload.sensor_id)
    if existing_sensor is not None and existing_sensor.tenant_id != token.tenant_id:
        raise HTTPException(status_code=409, detail="This sensor ID is already registered to another workspace.")
    existing_credential = db.scalar(
        select(SensorCredential).where(SensorCredential.sensor_id == payload.sensor_id)
    )
    if existing_credential is not None and existing_credential.revoked_at is None:
        raise HTTPException(status_code=409, detail="This sensor already has an active credential.")

    device_key = secrets.token_urlsafe(48)
    if existing_sensor is None:
        db.add(Sensor(
            tenant_id=token.tenant_id,
            sensor_id=payload.sensor_id,
            hostname=payload.hostname,
            interfaces=[],
            active_interface="pending",
            requested_interface="pending",
            agent_version="0.1.0",
            last_seen=now,
            capture_state="starting",
            packet_count=0,
            byte_count=0,
            packets_per_second=0.0,
            bytes_per_second=0.0,
            recent_packets=[],
            created_at=now,
            updated_at=now,
        ))
        db.flush()
    else:
        existing_sensor.hostname = payload.hostname
        existing_sensor.updated_at = now

    claim = db.execute(
        update(SensorEnrollmentToken)
        .where(
            SensorEnrollmentToken.id == token.id,
            SensorEnrollmentToken.consumed_at.is_(None),
            SensorEnrollmentToken.expires_at > now,
        )
        .values(consumed_at=now)
        .execution_options(synchronize_session=False)
    )
    if claim.rowcount != 1:
        db.rollback()
        raise HTTPException(status_code=401, detail="Enrollment code has expired or was already used.")
    if existing_credential is None:
        db.add(SensorCredential(
            tenant_id=token.tenant_id,
            sensor_id=payload.sensor_id,
            credential_hash=hash_secret(device_key),
        ))
    else:
        existing_credential.credential_hash = hash_secret(device_key)
        existing_credential.revoked_at = None
        existing_credential.last_used_at = None
    try:
        db.commit()
    except SQLAlchemyError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="Sensor enrollment could not be completed.") from exc
    return {
        "sensor_id": payload.sensor_id,
        "sensor_key": device_key,
        "message": "Sensor enrolled. Store this key securely; it will not be shown again.",
    }




class PairingStartRequest(BaseModel):
    sensor_id: str = Field(min_length=1, max_length=128)
    hostname: str = Field(min_length=1, max_length=255)


class PairingAuthorizeRequest(BaseModel):
    poll_secret: str = Field(min_length=32, max_length=128)


class PairingPollRequest(BaseModel):
    poll_secret: str = Field(min_length=32, max_length=128)


@router.post("/pairing/start", status_code=status.HTTP_201_CREATED)
def start_sensor_pairing(
    payload: PairingStartRequest,
    db: Session = Depends(get_database_session),
):
    """Create a short-lived pairing transaction for the desktop agent."""
    now = utc_now()
    db.execute(delete(SensorPairingSession).where(SensorPairingSession.expires_at < now))
    pairing_id = secrets.token_urlsafe(32)
    poll_secret = secrets.token_urlsafe(32)
    db.add(SensorPairingSession(
        id=pairing_id,
        poll_secret_hash=hash_secret(poll_secret),
        sensor_id=payload.sensor_id,
        hostname=payload.hostname,
        expires_at=utc_now() + timedelta(minutes=3),
    ))
    db.commit()
    return {"pairing_id": pairing_id, "poll_secret": poll_secret, "expires_in_seconds": 180}


@router.post("/pairing/{pairing_id}/authorize")
def authorize_sensor_pairing(
    pairing_id: str,
    payload: PairingAuthorizeRequest,
    request: Request,
    db: Session = Depends(get_database_session),
    tenant_id: int = Depends(get_current_tenant_id),
):
    """Authorize the pending device using the customer's existing browser session."""
    if getattr(request.state, "user_role", None) not in {"customer", "operator"}:
        raise HTTPException(status_code=403, detail="Customer login required.")
    pairing = db.get(SensorPairingSession, pairing_id)
    if pairing is None or _pairing_expired(pairing):
        raise HTTPException(status_code=404, detail="Pairing request expired. Restart the Sensor Agent.")
    if not secrets.compare_digest(pairing.poll_secret_hash, hash_secret(payload.poll_secret)):
        raise HTTPException(status_code=403, detail="Invalid pairing request.")
    tenant = db.get(Tenant, tenant_id)
    if tenant is None or not tenant.is_active:
        raise HTTPException(status_code=403, detail="Customer workspace is inactive.")
    if pairing.tenant_id is not None:
        if pairing.tenant_id != tenant_id:
            raise HTTPException(status_code=409, detail="This device pairing was already claimed.")
        return {"authorized": True}
    code = secrets.token_urlsafe(32)
    db.add(SensorEnrollmentToken(
        tenant_id=tenant_id,
        token_hash=hash_secret(code),
        expires_at=utc_now() + timedelta(minutes=5),
    ))
    pairing.tenant_id = tenant_id
    pairing.enrollment_code = code
    pairing.authorized_at = utc_now()
    db.commit()
    return {"authorized": True}


@router.post("/pairing/{pairing_id}/poll")
def poll_sensor_pairing(
    pairing_id: str,
    payload: PairingPollRequest,
    db: Session = Depends(get_database_session),
):
    """Let only the originating agent retrieve its authorized, short-lived code."""
    pairing = db.get(SensorPairingSession, pairing_id)
    if pairing is None or pairing.expires_at <= utc_now():
        raise HTTPException(status_code=404, detail="Pairing request expired.")
    if not secrets.compare_digest(pairing.poll_secret_hash, hash_secret(payload.poll_secret)):
        raise HTTPException(status_code=403, detail="Invalid pairing request.")
    if not pairing.enrollment_code or pairing.tenant_id is None:
        return {"status": "pending"}
    return {
        "status": "authorized",
        "enrollment_code": pairing.enrollment_code,
    }


@router.post("/{sensor_id}/revoke", status_code=status.HTTP_200_OK)
def revoke_sensor_credential(
    sensor_id: str,
    request: Request,
    db: Session = Depends(get_database_session),
    tenant_id: int = Depends(get_current_tenant_id),
):
    """Revoke a device key without exposing or returning its stored hash."""
    if getattr(request.state, "user_role", None) not in {"customer", "operator"}:
        raise HTTPException(status_code=403, detail="Customer login required.")
    credential = db.scalar(select(SensorCredential).where(
        SensorCredential.sensor_id == sensor_id,
        SensorCredential.tenant_id == tenant_id,
    ))
    if credential is None:
        raise HTTPException(status_code=404, detail="Sensor credential not found.")
    if credential.revoked_at is None:
        credential.revoked_at = utc_now()
        db.commit()
    return {"sensor_id": sensor_id, "revoked": True}
