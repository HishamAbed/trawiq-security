"""Tests for sensor heartbeats and remote adapter selection."""

from datetime import timedelta

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session
from sqlalchemy import select

from app.db.models.alert import Alert

from app.db.base import utc_now
from app.db.models.sensor import Sensor


def _heartbeat_payload() -> dict:
    return {
        "sensor_id": "sensor-test-001",
        "hostname": "SOC-LAB-PC",
        "active_interface": "Wi-Fi",
        "agent_version": "0.1.0",
        "interfaces": [
            {
                "name": "Wi-Fi",
                "description": "Wireless LAN adapter",
                "ip": "192.168.1.20",
                "mac": "00:11:22:33:44:55",
                "category": "wifi",
                "default_route": True,
                "can_capture": True,
            },
            {
                "name": "Ethernet",
                "description": "Ethernet adapter",
                "ip": "10.0.0.20",
                "mac": "00:11:22:33:44:66",
                "category": "ethernet",
                "default_route": False,
                "can_capture": True,
            },
            {
                "name": "Npcap Loopback Adapter",
                "description": "Loopback traffic capture",
                "ip": "127.0.0.1",
                "category": "loopback",
                "can_capture": False,
            },
        ],
    }


def test_sensor_heartbeat_registers_interfaces_and_returns_default(
    client: TestClient, db_session: Session
) -> None:
    response = client.post("/api/v1/sensors/heartbeat", json=_heartbeat_payload())

    assert response.status_code == 200
    assert response.json()["requested_interface"] == "Wi-Fi"

    listing = client.get("/api/v1/sensors")
    assert listing.status_code == 200
    data = listing.json()["items"]
    assert len(data) == 1
    assert data[0]["hostname"] == "SOC-LAB-PC"
    assert {item["name"] for item in data[0]["interfaces"]} == {
        "Wi-Fi",
        "Ethernet",
        "Npcap Loopback Adapter",
    }
    stored = db_session.get(Sensor, "sensor-test-001")
    assert stored is not None
    assert stored.active_interface == "Wi-Fi"


def test_operator_can_request_another_available_interface(
    client: TestClient,
) -> None:
    heartbeat = client.post(
        "/api/v1/sensors/heartbeat", json=_heartbeat_payload()
    )
    assert heartbeat.status_code == 200

    response = client.patch(
        "/api/v1/sensors/sensor-test-001/interface",
        json={"interface_name": "Ethernet"},
    )
    assert response.status_code == 200
    assert response.json()["requested_interface"] == "Ethernet"
    assert response.json()["active_interface"] == "Wi-Fi"


def test_sensor_cannot_be_switched_to_unknown_or_loopback_interface(
    client: TestClient,
) -> None:
    client.post("/api/v1/sensors/heartbeat", json=_heartbeat_payload())

    unknown = client.patch(
        "/api/v1/sensors/sensor-test-001/interface",
        json={"interface_name": "No Such Adapter"},
    )
    assert unknown.status_code == 422

    loopback = client.patch(
        "/api/v1/sensors/sensor-test-001/interface",
        json={"interface_name": "Npcap Loopback Adapter"},
    )
    assert loopback.status_code == 422


def test_sensor_heartbeat_requires_sensor_api_key(
    anonymous_client: TestClient,
) -> None:
    response = anonymous_client.post(
        "/api/v1/sensors/heartbeat", json=_heartbeat_payload()
    )
    assert response.status_code == 401


def test_sensor_registry_requires_an_operator_session(
    anonymous_client: TestClient,
) -> None:
    response = anonymous_client.get("/api/v1/sensors")
    assert response.status_code == 401



def test_sensor_applies_requested_interface_on_next_heartbeat(
    client: TestClient,
) -> None:
    payload = _heartbeat_payload()
    initial = client.post("/api/v1/sensors/heartbeat", json=payload)
    assert initial.status_code == 200

    requested = client.patch(
        "/api/v1/sensors/sensor-test-001/interface",
        json={"interface_name": "Ethernet"},
    )
    assert requested.status_code == 200
    assert requested.json()["active_interface"] == "Wi-Fi"
    assert requested.json()["requested_interface"] == "Ethernet"

    # The next agent heartbeat confirms that it switched the capture adapter.
    payload["active_interface"] = "Ethernet"
    acknowledged = client.post("/api/v1/sensors/heartbeat", json=payload)
    assert acknowledged.status_code == 200
    assert acknowledged.json()["active_interface"] == "Ethernet"
    assert acknowledged.json()["requested_interface"] == "Ethernet"


def test_offline_sensor_cannot_receive_interface_change_request(
    client: TestClient,
    db_session: Session,
) -> None:
    registered = client.post(
        "/api/v1/sensors/heartbeat", json=_heartbeat_payload()
    )
    assert registered.status_code == 200

    sensor = db_session.get(Sensor, "sensor-test-001")
    assert sensor is not None
    sensor.last_seen = utc_now() - timedelta(seconds=31)
    db_session.commit()

    response = client.patch(
        "/api/v1/sensors/sensor-test-001/interface",
        json={"interface_name": "Ethernet"},
    )
    assert response.status_code == 409
    assert "offline" in response.json()["detail"].lower()



def test_sensor_heartbeat_persists_actual_packet_telemetry(
    client: TestClient,
    db_session: Session,
) -> None:
    payload = _heartbeat_payload()
    packet_timestamp = utc_now().isoformat()
    payload.update(
        {
            "capture_state": "capturing",
            "packet_count": 125,
            "byte_count": 18420,
            "packets_per_second": 12.5,
            "bytes_per_second": 1842.0,
            "last_packet_at": packet_timestamp,
            "recent_packets": [
                {
                    "timestamp": packet_timestamp,
                    "interface_name": "Wi-Fi",
                    "direction": "OUTBOUND",
                    "src_ip": "192.168.1.20",
                    "dst_ip": "1.1.1.1",
                    "src_port": 51515,
                    "dst_port": 443,
                    "src_mac": "00:11:22:33:44:55",
                    "dst_mac": "aa:bb:cc:dd:ee:ff",
                    "protocol": "TCP",
                    "length": 74,
                }
            ],
        }
    )

    response = client.post("/api/v1/sensors/heartbeat", json=payload)
    assert response.status_code == 200

    listing = client.get("/api/v1/sensors")
    assert listing.status_code == 200
    sensor = listing.json()["items"][0]
    assert sensor["capture_state"] == "capturing"
    assert sensor["packet_count"] == 125
    assert sensor["byte_count"] == 18420
    assert sensor["packets_per_second"] == 12.5
    assert sensor["bytes_per_second"] == 1842.0
    assert sensor["recent_packets"][0]["protocol"] == "TCP"
    assert sensor["recent_packets"][0]["dst_ip"] == "1.1.1.1"
    assert "payload" not in sensor["recent_packets"][0]

    stored = db_session.get(Sensor, "sensor-test-001")
    assert stored is not None
    assert stored.packet_count == 125
    assert len(stored.recent_packets) == 1


def test_sensor_listing_returns_only_newest_packets(
    client: TestClient,
    db_session: Session,
) -> None:
    """The full detection window is stored, but the polled response stays small."""
    payload = _heartbeat_payload()
    payload["recent_packets"] = [
        {
            "timestamp": utc_now().isoformat(),
            "interface_name": "Wi-Fi",
            "direction": "OUTBOUND",
            "src_ip": "192.168.1.20",
            "dst_ip": "1.1.1.1",
            "src_port": 50000 + index,
            "dst_port": 53,
            "protocol": "UDP",
            "length": 74,
        }
        for index in range(250)
    ]
    assert client.post("/api/v1/sensors/heartbeat", json=payload).status_code == 200

    stored = db_session.get(Sensor, "sensor-test-001")
    assert stored is not None
    assert len(stored.recent_packets) == 250

    packets = client.get("/api/v1/sensors").json()["items"][0]["recent_packets"]
    assert [packet["src_port"] for packet in packets] == list(range(50150, 50250))


def test_sensor_heartbeat_runs_backend_syn_flood_detection(
    client: TestClient,
    db_session: Session,
) -> None:
    payload = _heartbeat_payload()
    base_time = utc_now() - timedelta(seconds=0.5)
    packets = []
    for index in range(30):
        packets.append({
            "timestamp": base_time.isoformat(),
            "interface_name": "Wi-Fi",
            "direction": "OBSERVED",
            "src_ip": "192.0.2.10",
            "dst_ip": "198.51.100.20",
            "src_port": 40000 + index,
            "dst_port": 443,
            "protocol": "TCP",
            "length": 60,
            "layers": {
                "transport": {
                    "name": "TCP",
                    "flags": "S",
                    "sequence_number": 1000 + index,
                    "acknowledgment_number": 0,
                }
            },
        })
    packets.append({
        "timestamp": utc_now().isoformat(),
        "interface_name": "Wi-Fi",
        "direction": "OBSERVED",
        "src_ip": "192.0.2.10",
        "dst_ip": "198.51.100.20",
        "src_port": 41000,
        "dst_port": 443,
        "protocol": "TCP",
        "length": 60,
        "layers": {
            "transport": {
                "name": "TCP",
                "flags": "S",
                "sequence_number": 9000,
                "acknowledgment_number": 0,
            }
        },
    })
    payload.update({
        "capture_state": "capturing",
        "packet_count": len(packets),
        "byte_count": len(packets) * 60,
        "recent_packets": packets,
    })

    response = client.post("/api/v1/sensors/heartbeat", json=payload)

    assert response.status_code == 200
    alert = db_session.scalar(
        select(Alert).where(Alert.attack_type == "TCP SYN Flood")
    )
    assert alert is not None
    assert alert.severity == "high"
    assert alert.src_ip == "192.0.2.10"
    assert alert.dst_ip == "198.51.100.20"
    assert alert.occurrence_count >= 1
