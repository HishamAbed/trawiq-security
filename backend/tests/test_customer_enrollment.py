"""Customer account and one-time sensor enrollment integration tests."""
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.db.models.sensor import Sensor
from app.db.models.sensor_credential import SensorCredential
from app.db.models.tenant import Tenant
from app.db.base import utc_now
from app.services.identity import hash_secret


def test_customer_login_enrolls_sensor_with_single_use_device_key(
    client: TestClient, db_session: Session, test_settings
):
    created = client.post(
        "/auth/customers",
        json={
            "name": "Customer Alpha",
            "slug": "customer-alpha",
            "email": "owner@alpha.example",
            "password": "a-long-customer-password-123",
        },
    )
    assert created.status_code == 201
    tenant_id = created.json()["tenant_id"]

    client.post("/auth/logout")
    login = client.post(
        "/auth/login",
        json={"username": created.json()["username"], "account_type": "user", "password": "a-long-customer-password-123"},
    )
    assert login.status_code == 200
    assert client.get("/auth/me").json()["role"] == "customer"

    issued = client.post("/api/v1/sensors/enrollment-codes", json={"expires_in_minutes": 15})
    assert issued.status_code == 201
    code = issued.json()["enrollment_code"]

    enrolled = client.post(
        "/api/v1/sensors/enroll",
        json={
            "enrollment_code": code,
            "sensor_id": "alpha-windows-pc",
            "hostname": "ALPHA-PC",
        },
    )
    assert enrolled.status_code == 201
    device_key = enrolled.json()["sensor_key"]
    assert len(device_key) > 40

    beta_tenant = Tenant(name="Customer Beta", slug="customer-beta")
    db_session.add(beta_tenant)
    db_session.flush()
    db_session.add(Sensor(
        tenant_id=beta_tenant.id,
        sensor_id="beta-foreign-pc",
        hostname="BETA-PC",
        interfaces=[{"name": "Ethernet", "can_capture": True}],
        active_interface="Ethernet",
        requested_interface="Ethernet",
        agent_version="1.0.0",
        last_seen=utc_now(),
        capture_state="capturing",
        packet_count=1,
        byte_count=100,
        packets_per_second=0.0,
        bytes_per_second=0.0,
        recent_packets=[],
    ))
    db_session.commit()

    sensor = db_session.get(Sensor, "alpha-windows-pc")
    assert sensor is not None
    assert sensor.tenant_id == tenant_id
    credential = db_session.query(SensorCredential).filter_by(sensor_id="alpha-windows-pc").one()
    assert credential.credential_hash == hash_secret(device_key)
    assert credential.credential_hash != device_key

    heartbeat = {
        "sensor_id": "alpha-windows-pc",
        "hostname": "ALPHA-PC",
        "interfaces": [{"name": "Ethernet", "can_capture": True}],
        "active_interface": "Ethernet",
        "agent_version": "1.0.0",
        "capture_state": "capturing",
        "packet_count": 7,
        "byte_count": 700,
    }
    accepted = client.post(
        "/api/v1/sensors/heartbeat",
        json=heartbeat,
        headers={"X-TRAWIQ-SENSOR-KEY": device_key},
    )
    assert accepted.status_code == 200

    replay = client.post(
        "/api/v1/sensors/enroll",
        json={
            "enrollment_code": code,
            "sensor_id": "alpha-second-pc",
            "hostname": "ALPHA-SECOND",
        },
    )
    assert replay.status_code == 401

    forged = dict(heartbeat, sensor_id="another-device")
    rejected = client.post(
        "/api/v1/sensors/heartbeat",
        json=forged,
        headers={"X-TRAWIQ-SENSOR-KEY": device_key},
    )
    assert rejected.status_code == 403

    revocation = client.post("/api/v1/sensors/alpha-windows-pc/revoke")
    assert revocation.status_code == 200
    after_revoke = client.post(
        "/api/v1/sensors/heartbeat",
        json=heartbeat,
        headers={"X-TRAWIQ-SENSOR-KEY": device_key},
    )
    assert after_revoke.status_code == 401

    renewed_code = client.post("/api/v1/sensors/enrollment-codes", json={}).json()["enrollment_code"]
    renewed = client.post(
        "/api/v1/sensors/enroll",
        json={
            "enrollment_code": renewed_code,
            "sensor_id": "alpha-windows-pc",
            "hostname": "ALPHA-PC",
        },
    )
    assert renewed.status_code == 201
    new_device_key = renewed.json()["sensor_key"]
    old_key_rejected = client.post(
        "/api/v1/sensors/heartbeat",
        json=heartbeat,
        headers={"X-TRAWIQ-SENSOR-KEY": device_key},
    )
    assert old_key_rejected.status_code == 401
    new_key_accepted = client.post(
        "/api/v1/sensors/heartbeat",
        json=heartbeat,
        headers={"X-TRAWIQ-SENSOR-KEY": new_device_key},
    )
    assert new_key_accepted.status_code == 200

    revoked = client.get("/api/v1/sensors")
    assert revoked.status_code == 200
    assert [item["sensor_id"] for item in revoked.json()["items"]] == ["alpha-windows-pc"]
    foreign_update = client.patch(
        "/api/v1/sensors/beta-foreign-pc/interface",
        json={"interface_name": "Ethernet"},
    )
    assert foreign_update.status_code == 404


def test_sensor_device_key_must_be_valid_and_not_revoked(
    client: TestClient, db_session: Session
):
    response = client.post(
        "/api/v1/flows",
        json={"flows": []},
        headers={"X-TRAWIQ-SENSOR-KEY": "not-a-valid-device-key"},
    )
    assert response.status_code == 401
