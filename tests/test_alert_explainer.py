import pytest

from ai_assistant.explain_alert import explain_alert, explain_alerts


def test_known_syn_flood_has_context_and_safe_language():
    result = explain_alert({
        "type": "SYN_FLOOD",
        "severity": "HIGH",
        "protocol": "TCP",
        "source": "192.0.2.10",
        "destination": "198.51.100.20:443",
        "evidence": {"syn_count": 80, "incomplete_ratio": 0.95},
    })

    assert result["rule_id"] == "SYN_FLOOD"
    assert result["knowledge_source"] == "built_in_rule_guidance"
    assert result["source"] == "192.0.2.10"
    assert result["evidence"]["syn_count"] == 80
    assert result["recommended_actions"]
    assert result["is_attack_confirmed"] is False
    assert "not an AI verdict" in result["disclaimer"]


def test_unknown_rule_uses_generic_fallback_without_inventing_attack():
    result = explain_alert({
        "rule_id": "CUSTOM_RULE_123",
        "description": "Custom detector event",
        "severity": "MEDIUM",
    })

    assert result["rule_id"] == "CUSTOM_RULE_123"
    assert result["what_happened"] == "Custom detector event"
    assert result["knowledge_source"] == "generic_fallback"
    assert result["is_attack_confirmed"] is False
    assert len(result["recommended_actions"]) >= 1


def test_explain_alerts_supports_alert_manager_export_shape():
    payload = {
        "summary": {"total": 1},
        "alerts": [{"type": "DNS_NXDOMAIN_BURST", "severity": "LOW"}],
    }

    result = explain_alerts(payload)

    assert result["summary"] == payload["summary"]
    assert len(result["explanations"]) == 1
    assert result["explanations"][0]["rule_id"] == "DNS_NXDOMAIN_BURST"


def test_explain_alert_rejects_non_mapping():
    with pytest.raises(TypeError):
        explain_alert("not an alert")


def test_backend_alert_record_uses_attack_type_and_evidence_summary():
    result = explain_alert({
        "attack_type": "SYN_FLOOD",
        "severity": "high",
        "protocol": "TCP",
        "src_ip": "192.0.2.5",
        "dst_ip": "198.51.100.8",
        "evidence_summary": {"syn_count": 45},
        "recommended_action": "Review the target service.",
    })

    assert result["rule_id"] == "SYN_FLOOD"
    assert result["source"] == "192.0.2.5"
    assert result["destination"] == "198.51.100.8"
    assert result["evidence"]["syn_count"] == 45
    assert result["existing_recommended_action"] == "Review the target service."
