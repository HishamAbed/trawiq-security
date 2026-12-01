"""Regression tests proving API reads remain inside the authenticated tenant."""

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.db.base import utc_now
from app.db.models.alert import Alert
from app.db.models.sensor import Sensor
from app.db.models.tenant import Tenant


def test_operator_cannot_list_or_modify_another_tenants_sensor(
    client: TestClient, db_session: Session
) -> None:
    db_session.add(Tenant(id=2, name="Customer Two", slug="customer-two"))
    db_session.add(
        Sensor(
            tenant_id=2,
            sensor_id="customer-two-sensor",
            hostname="CUSTOMER-TWO-PC",
            interfaces=[],
            active_interface="Ethernet",
            requested_interface="Ethernet",
            agent_version="1.0.0",
            last_seen=utc_now(),
            capture_state="capturing",
            packet_count=12,
            byte_count=1200,
            packets_per_second=1.0,
            bytes_per_second=100.0,
            recent_packets=[],
        )
    )
    db_session.commit()

    listing = client.get("/api/v1/sensors")
    assert listing.status_code == 200
    assert all(item["sensor_id"] != "customer-two-sensor" for item in listing.json()["items"])

    update = client.patch(
        "/api/v1/sensors/customer-two-sensor/interface",
        json={"interface_name": "Ethernet"},
    )
    assert update.status_code == 404


def test_operator_cannot_list_or_read_another_tenants_alert(
    client: TestClient, db_session: Session
) -> None:
    now = utc_now()
    db_session.add(Tenant(id=2, name="Customer Two", slug="customer-two"))
    foreign_alert = Alert(
        tenant_id=2,
        attack_type="CrossTenantTest",
        severity="high",
        status="new",
        description="Tenant two test alert",
        recommended_action="Investigate",
        occurrence_count=1,
        detection_sources=["rules"],
        evidence_summary={},
        first_seen=now,
        last_seen=now,
        created_at=now,
        updated_at=now,
    )
    db_session.add(foreign_alert)
    db_session.commit()
    foreign_id = foreign_alert.id

    listing = client.get("/api/v1/alerts")
    assert listing.status_code == 200
    assert all(item["id"] != foreign_id for item in listing.json()["items"])

    detail = client.get(f"/api/v1/alerts/{foreign_id}")
    assert detail.status_code == 404

    stats = client.get("/api/v1/dashboard/stats")
    assert stats.status_code == 200
    assert stats.json()["total_alerts"] == 0
