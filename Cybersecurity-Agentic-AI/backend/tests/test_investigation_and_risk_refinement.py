"""Unit tests for Phase 2: investigation evidence separation, suggested MITRE mappings, and risk refinement."""

import math
import sys
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from agents.investigation_agent import ThreatInvestigationAgent  # noqa: E402
from agents.reporting_agent import ReportingLearningAgent  # noqa: E402
from agents.risk_agent import RiskAssessmentAgent  # noqa: E402
from security.mitre_mapping import map_attack_to_mitre  # noqa: E402


def test_mitre_mapping_is_marked_as_unconfirmed_suggestion():
    """Verify MITRE mappings explicitly identify themselves as unconfirmed category suggestions."""
    ddos_map = map_attack_to_mitre("DDoS")
    assert ddos_map["mapping_type"] == "suggested_category_mapping"
    assert ddos_map["is_confirmed_behavior"] is False
    assert "Impact" in ddos_map["tactics"]
    assert len(ddos_map["techniques"]) >= 1
    assert all(t["confidence"] == "suggested" for t in ddos_map["techniques"])

    unknown_map = map_attack_to_mitre("UnknownCategoryXYZ")
    assert unknown_map["tactics"] == ["Unmapped"]
    assert unknown_map["techniques"] == []
    assert unknown_map["is_confirmed_behavior"] is False


def test_investigation_agent_separates_observed_historical_inferred_and_unavailable():
    """Verify ThreatInvestigationAgent separates all five evidence categories cleanly."""
    agent = ThreatInvestigationAgent()
    event = {
        "source_type": "suricata",
        "source_ip": "203.0.113.45",
        "destination_ip": "10.0.0.10",
        "source_port": 51234,
        "destination_port": 80,
        "protocol": "TCP",
        "raw_features": {"Flow Duration": 1200, "Total Fwd Packets": 20},
    }
    detection = {
        "model_name": "cicids2017_xgb_200k_clean",
        "is_malicious": True,
        "predicted_label": "DDoS",
        "attack_category": "DDoS",
        "confidence": 0.96,
        "low_feature_coverage": True,
        "coverage_warning": "Low feature coverage (6/77 features populated).",
    }

    result = agent.run(event=event, detection=detection, db=None)
    ev = result["evidence"]

    assert ev["observed_network_evidence"]["source_ip"] == "203.0.113.45"
    assert ev["observed_network_evidence"]["observed_flow_features"]["Flow Duration"] == 1200
    assert ev["historical_event_patterns"]["db_queried"] is False
    assert ev["historical_event_patterns"]["repeat_pattern_observed"] is False
    assert ev["inferred_findings"]["predicted_label"] == "DDoS"
    assert ev["inferred_findings"]["low_feature_coverage"] is True
    assert ev["suggested_mitre_mappings"]["is_confirmed_behavior"] is False
    assert any("historical_database_correlation" in item for item in ev["unavailable_evidence"])
    assert any("complete_ml_feature_vector" in item for item in ev["unavailable_evidence"])


def test_risk_agent_does_not_award_points_for_suggested_mitre_and_handles_invalid_inputs():
    """Verify RiskAgent gives 0 pts for MITRE, 0 pts for isolated single events, and handles invalid inputs safely."""
    risk_agent = RiskAssessmentAgent()
    det = {"is_malicious": True, "attack_category": "DDoS", "confidence": 0.90}

    inv_with_mitre = {
        "repeated_pattern_count": 1,
        "prior_malicious_count": 0,
        "mitre_techniques": [{"id": "T1498"}, {"id": "T1498.001"}],
    }
    inv_without_mitre = {
        "repeated_pattern_count": 1,
        "prior_malicious_count": 0,
        "mitre_techniques": [],
    }

    r1 = risk_agent.run(detection=det, investigation=inv_with_mitre)
    r2 = risk_agent.run(detection=det, investigation=inv_without_mitre)

    assert r1["score_breakdown"]["mitre_evidence_component"] == 0.0
    assert r1["score_breakdown"]["frequency_component"] == 0.0
    assert r1["risk_score"] == r2["risk_score"]
    assert r1["risk_level"] == "High"  # 0.90*45 + 35 = 75.5 >= 65

    # Without a valid source_ip or correlation_available flag, historical points remain 0.0
    r_unreliable = risk_agent.run(
        detection=det,
        investigation={"repeated_pattern_count": 4, "prior_malicious_count": 2},
    )
    assert r_unreliable["score_breakdown"]["frequency_component"] == 0.0

    # Meaningful historical repetition with validated source_ip increases score
    r_repeat = risk_agent.run(
        detection=det,
        investigation={
            "source_ip": "198.51.100.44",
            "historical_event_patterns": {
                "correlation_available": True,
                "correlation_key": "source_ip=198.51.100.44",
                "total_matching_records": 4,
                "prior_events_excluding_current": 3,
                "prior_malicious_records": 2,
            },
        },
    )
    assert r_repeat["score_breakdown"]["frequency_component"] == 16.0
    assert r_repeat["risk_score"] == 91.5
    assert r_repeat["risk_level"] == "Critical"

    # Missing/NaN/invalid evidence handled safely without exceptions
    r_invalid = risk_agent.run(
        detection={"is_malicious": True, "attack_category": None, "confidence": math.nan},
        investigation=None,
    )
    assert r_invalid["score_breakdown"]["confidence_component"] == 0.0
    assert r_invalid["risk_score"] == 22.0
    assert r_invalid["risk_level"] == "Low"


def test_reporting_agent_includes_separated_evidence_and_risk_rationale():
    """Verify ReportingLearningAgent includes separated investigation sections and risk_level_rationale."""
    rep_agent = ReportingLearningAgent()
    out = rep_agent.run(
        incident_uid="INC-TEST-PHASE2",
        event={"source_ip": "203.0.113.45", "destination_ip": "10.0.0.10"},
        detection={"attack_category": "DDoS", "predicted_label": "DDoS", "confidence": 0.92},
        investigation={
            "repeated_pattern_count": 1,
            "observed_network_evidence": {"source_ip": "203.0.113.45"},
            "historical_event_patterns": {"repeat_pattern_observed": False},
            "inferred_findings": {"attack_category": "DDoS"},
            "suggested_mitre_mappings": {"is_confirmed_behavior": False},
            "mitre_tactics": ["Impact"],
            "mitre_techniques": [{"id": "T1498", "name": "Network Denial of Service"}],
            "unavailable_data": ["full_packet_payload_pcap"],
            "summary": "Summary",
            "llm_used": False,
        },
        risk={"risk_score": 76.4, "risk_level": "High", "explanation": "Assigned High risk (76.4/100)..."},
        response={"action_type": "simulate_block_ip", "approval_status": "pending", "execution_status": "pending", "simulation_mode": True},
    )
    rep = out["report_json"]
    assert rep["investigation"]["observed_network_evidence"]["source_ip"] == "203.0.113.45"
    assert rep["investigation"]["suggested_mitre_mappings"]["is_confirmed_behavior"] is False
    assert rep["risk_level_rationale"] == "Assigned High risk (76.4/100)..."
