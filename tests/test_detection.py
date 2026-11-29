"""Unit tests for normalized detection alert management."""

import unittest

from detection.alert_manager import AlertManager, normalize_alert


class TestAlertManager(unittest.TestCase):
    def test_normalize_alert_converts_endpoints_and_protocol(self):
        result = normalize_alert({
            "type": "SYN_FLOOD",
            "severity": "high",
            "source": ("192.0.2.10", 51514),
            "destination": ("198.51.100.20", 443),
        })
        self.assertEqual(result["protocol"], "TCP")
        self.assertEqual(result["source"], "192.0.2.10:51514")
        self.assertEqual(result["destination"], "198.51.100.20:443")
        self.assertEqual(result["rule_id"], "SYN_FLOOD")

    def test_deduplicates_same_alert_in_time_bucket(self):
        manager = AlertManager(deduplication_seconds=1)
        first = {
            "type": "UDP_FLOOD",
            "protocol": "UDP",
            "source": "192.0.2.1",
            "destination": "198.51.100.5",
            "timestamp": 100.1,
            "severity": "HIGH",
        }
        second = {**first, "timestamp": 100.8}
        self.assertTrue(manager.add_alert(first))
        self.assertFalse(manager.add_alert(second))
        self.assertEqual(manager.summary()["total"], 1)

    def test_severity_order_and_summary(self):
        manager = AlertManager()
        manager.add_many([
            {"type": "LOW_RULE", "protocol": "TCP", "severity": "LOW", "timestamp": 2},
            {"type": "CRITICAL_RULE", "protocol": "TCP", "severity": "CRITICAL", "timestamp": 1},
        ])
        alerts = manager.get_alerts()
        self.assertEqual(alerts[0]["severity"], "CRITICAL")
        summary = manager.summary()
        self.assertEqual(summary["total"], 2)
        self.assertEqual(summary["by_severity"]["LOW"], 1)
        self.assertEqual(summary["by_severity"]["CRITICAL"], 1)

    def test_rejects_non_positive_deduplication_window(self):
        with self.assertRaises(ValueError):
            AlertManager(deduplication_seconds=0)


if __name__ == "__main__":
    unittest.main()
