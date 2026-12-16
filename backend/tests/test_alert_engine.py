"""Unit tests for the independent AlertEngine service."""

from datetime import datetime, timezone

from sqlalchemy.orm import Session

from app.core.config import Settings
from app.db.models.detection_event import DetectionEvent
from app.db.models.flow import NetworkFlow
from app.services.alert_engine import AlertEngine


def _make_flow(db_session: Session, ext_id: str) -> NetworkFlow:
    flow = NetworkFlow(
        external_flow_id=ext_id,
        src_ip="10.0.0.5",
        dst_ip="10.0.0.10",
        src_port=40000,
        dst_port=80,
        protocol="TCP",
        first_seen=datetime(2026, 11, 28, 18, 0, 0, tzinfo=timezone.utc),
        last_seen=datetime(2026, 11, 28, 18, 0, 5, tzinfo=timezone.utc),
        packet_count=10,
        byte_count=1200,
        metadata_json={},
    )
    db_session.add(flow)
    db_session.flush()
    return flow


def test_alert_engine_correlates_compatible_rules_and_ml_events(
    db_session: Session, test_settings: Settings
) -> None:
    flow = _make_flow(db_session, "corr-flow-1")
    engine = AlertEngine(settings=test_settings)

    rule_event = DetectionEvent(
        external_event_id="r-1",
        flow_id=flow.id,
        external_flow_id=flow.external_flow_id,
        source="rules",
        attack_type="DDoS",
        classification_result="rule_match",
        is_attack=True,
        severity="medium",
        rule_id="RULE_DDOS",
        src_ip=flow.src_ip,
        dst_ip=flow.dst_ip,
        protocol=flow.protocol,
        detected_at=datetime(2026, 11, 28, 18, 0, 2, tzinfo=timezone.utc),
        evidence={"recommended_action": "Rate limit source IP."},
    )
    db_session.add(rule_event)
    db_session.flush()

    res1 = engine.process_event(db_session, rule_event)
    assert res1.generated is True
    assert res1.correlated is False
    assert res1.alert is not None
    assert res1.alert.severity == "medium"
    assert res1.alert.recommended_action == "Rate limit source IP."

    ml_event = DetectionEvent(
        external_event_id="m-1",
        flow_id=flow.id,
        external_flow_id=flow.external_flow_id,
        source="ml",
        attack_type="ddos",
        predicted_class="DDoS",
        classification_result="attack",
        is_attack=True,
        severity="high",
        confidence_score=0.95,
        model_name="sgd_model_v2",
        src_ip=flow.src_ip,
        dst_ip=flow.dst_ip,
        protocol=flow.protocol,
        detected_at=datetime(2026, 11, 28, 18, 0, 4, tzinfo=timezone.utc),
        evidence={},
    )
    db_session.add(ml_event)
    db_session.flush()

    res2 = engine.process_event(db_session, ml_event)
    assert res2.generated is False
    assert res2.correlated is True
    assert res2.alert is not None
    assert res2.alert.id == res1.alert.id
    assert res2.alert.occurrence_count == 2
    assert res2.alert.severity == "high"
    assert set(res2.alert.detection_sources) == {"rules", "ml"}
    assert len(res2.alert.evidence_summary["events"]) == 2


def test_alert_engine_does_not_merge_unrelated_flows_with_same_src_ip(
    db_session: Session, test_settings: Settings
) -> None:
    flow_a = _make_flow(db_session, "flow-a")
    flow_b = _make_flow(db_session, "flow-b")
    engine = AlertEngine(settings=test_settings)

    ev_a = DetectionEvent(
        external_event_id="ev-a",
        flow_id=flow_a.id,
        external_flow_id=flow_a.external_flow_id,
        source="rules",
        attack_type="PortScan",
        is_attack=True,
        severity="low",
        rule_id="R_SCAN",
        src_ip="10.0.0.5",
        dst_ip="10.0.0.10",
        protocol="TCP",
        detected_at=datetime(2026, 11, 28, 18, 0, 1, tzinfo=timezone.utc),
        evidence={},
    )
    ev_b = DetectionEvent(
        external_event_id="ev-b",
        flow_id=flow_b.id,
        external_flow_id=flow_b.external_flow_id,
        source="rules",
        attack_type="PortScan",
        is_attack=True,
        severity="low",
        rule_id="R_SCAN",
        src_ip="10.0.0.5",
        dst_ip="10.0.0.10",
        protocol="TCP",
        detected_at=datetime(2026, 11, 28, 18, 0, 2, tzinfo=timezone.utc),
        evidence={},
    )
    db_session.add_all([ev_a, ev_b])
    db_session.flush()

    res_a = engine.process_event(db_session, ev_a)
    res_b = engine.process_event(db_session, ev_b)
    assert res_a.alert is not None and res_b.alert is not None
    assert res_a.alert.id != res_b.alert.id


def test_alert_engine_prevents_duplicate_processing_and_benign_ml(
    db_session: Session, test_settings: Settings
) -> None:
    engine = AlertEngine(settings=test_settings)

    benign_ml = DetectionEvent(
        external_event_id="m-benign",
        source="ml",
        predicted_class="BENIGN",
        is_attack=False,
        confidence_score=0.99,
        model_name="sgd_model_v2",
        detected_at=datetime(2026, 11, 28, 18, 0, 1, tzinfo=timezone.utc),
        evidence={},
    )
    db_session.add(benign_ml)
    db_session.flush()
    res_benign = engine.process_event(db_session, benign_ml)
    assert res_benign.generated is False
    assert res_benign.alert is None

    ambiguous_ml = DetectionEvent(
        external_event_id="m-ambig",
        source="ml",
        predicted_class="Bot",
        is_attack=None,
        confidence_score=0.85,
        model_name="sgd_model_v2",
        detected_at=datetime(2026, 11, 28, 18, 0, 2, tzinfo=timezone.utc),
        evidence={},
    )
    db_session.add(ambiguous_ml)
    db_session.flush()
    res_ambig = engine.process_event(db_session, ambiguous_ml)
    assert res_ambig.generated is False
    assert res_ambig.alert is None

    rule_ev = DetectionEvent(
        external_event_id="r-dup",
        source="rules",
        attack_type="Infiltration",
        is_attack=True,
        severity=None,
        rule_id="R_INF",
        detected_at=datetime(2026, 11, 28, 18, 0, 3, tzinfo=timezone.utc),
        evidence={},
    )
    db_session.add(rule_ev)
    db_session.flush()
    first = engine.process_event(db_session, rule_ev)
    second = engine.process_event(db_session, rule_ev)
    assert first.generated is True
    assert first.alert is not None
    assert first.alert.severity == "unknown"
    assert second.generated is False
    assert second.correlated is False


def test_alert_engine_correlates_packet_events_without_flow_by_five_tuple(
    db_session: Session, test_settings: Settings
) -> None:
    engine = AlertEngine(settings=test_settings)
    first = DetectionEvent(
        external_event_id="packet-event-1",
        source="rules",
        attack_type="TCP SYN Flood",
        classification_result="rule_match",
        is_attack=True,
        severity="high",
        rule_id="TCP_SYN_FLOOD",
        src_ip="192.0.2.10",
        dst_ip="198.51.100.20",
        src_port=41000,
        dst_port=443,
        protocol="TCP",
        detected_at=datetime(2026, 11, 28, 18, 0, 1, tzinfo=timezone.utc),
        evidence={},
    )
    second = DetectionEvent(
        external_event_id="packet-event-2",
        source="rules",
        attack_type="TCP SYN Flood",
        classification_result="rule_match",
        is_attack=True,
        severity="high",
        rule_id="TCP_SYN_FLOOD",
        src_ip="192.0.2.10",
        dst_ip="198.51.100.20",
        src_port=41000,
        dst_port=443,
        protocol="TCP",
        detected_at=datetime(2026, 11, 28, 18, 0, 2, tzinfo=timezone.utc),
        evidence={},
    )
    db_session.add_all([first, second])
    db_session.flush()

    created = engine.process_event(db_session, first)
    correlated = engine.process_event(db_session, second)

    assert created.generated is True
    assert created.alert is not None
    assert correlated.generated is False
    assert correlated.correlated is True
    assert correlated.alert is not None
    assert correlated.alert.id == created.alert.id
    assert correlated.alert.occurrence_count == 2
