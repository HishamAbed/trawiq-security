import unittest

from ai_assistant.explain_alert import explain_alert


class TestExplainAlert(unittest.TestCase):
    def test_known_rule_has_specific_explanation(self):
        result = explain_alert({
            "rule_id": "TCP_SYN_FLOOD",
            "severity": "HIGH",
            "source": "192.0.2.10",
            "destination": "198.51.100.20",
            "protocol": "TCP",
            "evidence": {"syn_count": 40},
        })
        self.assertEqual(result["context"]["severity"], "HIGH")
        self.assertIn("SYN", result["title"])
        self.assertTrue(result["recommended_actions"])
        self.assertEqual(result["evidence"]["syn_count"], 40)

    def test_ml_prediction_is_not_called_confirmed_incident(self):
        result = explain_alert({
            "predicted_class": "DDoS",
            "severity": "MEDIUM",
            "protocol": "TCP",
        })
        self.assertIn("Model classified", result["title"])
        self.assertTrue(any("not a confirmed incident" in x for x in result["recommended_actions"]))

    def test_unknown_alert_has_safe_fallback(self):
        result = explain_alert({"type": "NEW_RULE"})
        self.assertEqual(result["context"]["attack_type"], "NEW_RULE")
        self.assertTrue(result["limitations"])
        self.assertTrue(any("Do not block" in x for x in result["recommended_actions"]))

    def test_rejects_non_mapping(self):
        with self.assertRaises(TypeError):
            explain_alert("not-an-alert")


if __name__ == "__main__":
    unittest.main()
