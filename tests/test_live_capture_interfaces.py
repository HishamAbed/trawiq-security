"""Tests for live network-interface discovery and refresh."""

from types import SimpleNamespace

from scapy.all import conf

from detection.live_capture import LiveCapture


class FakeInterfaces:
    def __init__(self, interfaces):
        self._interfaces = interfaces

    def values(self):
        return list(self._interfaces)


def test_get_interfaces_refreshes_adapter_list_and_marks_default_route(monkeypatch):
    adapter = SimpleNamespace(
        name="Wi-Fi",
        description="Wireless LAN adapter",
        ip="192.168.1.25",
        mac="00:11:22:33:44:55",
    )
    monkeypatch.setattr(conf, "ifaces", FakeInterfaces([adapter]))
    monkeypatch.setattr(
        conf.route,
        "route",
        lambda _destination: (adapter, "192.168.1.25", "192.168.1.1"),
    )

    capture = LiveCapture()
    capture.interfaces = []

    discovered = capture.get_interfaces()

    assert capture.interfaces == [adapter]
    assert len(discovered) == 1
    assert discovered[0]["name"] == "Wi-Fi"
    assert discovered[0]["category"] == "wifi"
    assert discovered[0]["ip"] == "192.168.1.25"
    assert discovered[0]["default_route"] is True
    assert discovered[0]["can_capture"] is True
