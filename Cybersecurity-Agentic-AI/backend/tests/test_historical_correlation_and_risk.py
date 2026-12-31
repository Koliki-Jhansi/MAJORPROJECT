"""Regression tests for source IP historical correlation, risk recalculation, and PortScan evidence."""

from datetime import datetime, timezone
import sys
from pathlib import Path

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from agents.investigation_agent import ThreatInvestigationAgent  # noqa: E402
from agents.risk_agent import RiskAssessmentAgent  # noqa: E402
from database.connection import Base  # noqa: E402
from database.models import DetectionResult, NetworkEvent  # noqa: E402


@pytest.fixture()
def isolated_db():
    """Provide an isolated in-memory SQLite database session."""
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(bind=engine)
    db = TestingSessionLocal()
    try:
        yield db
    finally:
        db.close()
        Base.metadata.drop_all(bind=engine)


def test_missing_and_multiple_placeholder_source_ips_never_correlate(isolated_db):
    """Missing/placeholder source IPs must never be grouped or award historical risk points."""
    db = isolated_db
    now = datetime.now(timezone.utc)

    # Insert multiple prior events with placeholder source IPs
    for i, sip in enumerate(["0.0.0.0", "0.0.0.0", "Not Available"]):
        evt = NetworkEvent(
            event_uid=f"placeholder-{i}",
            source_type="csv",
            source_ip=sip,
            destination_ip="10.0.0.10",
            destination_port=80,
            protocol="TCP",
            event_timestamp=now,
            raw_features={},
            status="processed",
        )
        db.add(evt)
        db.flush()
        db.add(
            DetectionResult(
                event_id=evt.id,
                model_name="cicids2017_xgb_200k_clean",
                model_version="1.0.0",
                is_malicious=True,
                predicted_label="DDoS",
                attack_category="DDoS",
                confidence=0.90,
                class_probabilities={"DDoS": 0.90},
                inference_time_ms=1.0,
            )
        )
    db.commit()

    inv_agent = ThreatInvestigationAgent()
    risk_agent = RiskAssessmentAgent()
    det = {
        "model_name": "cicids2017_xgb_200k_clean",
        "predicted_label": "DDoS",
        "attack_category": "DDoS",
        "is_malicious": True,
        "confidence": 0.80,
        "low_feature_coverage": False,
    }

    for test_ip in [None, "", "0.0.0.0", "Not Available"]:
        inv = inv_agent.run(
            event={"source_ip": test_ip, "destination_ip": "10.0.0.10", "destination_port": 80, "protocol": "TCP"},
            detection=det,
            db=db,
        )
        hist = inv["historical_event_patterns"]
        assert hist["correlation_available"] is False
        assert hist["correlation_key"] is None
        assert hist["total_matching_records"] == 0
        assert hist["prior_events_excluding_current"] == 0
        assert hist["prior_malicious_records"] == 0
        assert inv["repeated_pattern_count"] == 0
        assert inv["prior_malicious_count"] == 0

        risk = risk_agent.run(detection=det, investigation=inv)
        bd = risk["score_breakdown"]
        assert bd["frequency_component"] == 0.0
        # Recalculated without historical points: 0.80 * 45 (36.0) + DDoS weight (35.0) = 71.0
        assert risk["risk_score"] == 71.0


def test_valid_source_ip_excludes_current_event_and_matches_risk_counts(isolated_db):
    """Valid source IP counts exclude current event and match between Investigation and Risk agents."""
    db = isolated_db
    now = datetime.now(timezone.utc)
    target_ip = "203.0.113.77"

    # Two prior events from target_ip (1 malicious, 1 benign)
    e1 = NetworkEvent(
        event_uid="valid-hist-1",
        source_type="csv",
        source_ip=target_ip,
        destination_ip="10.0.0.20",
        destination_port=80,
        protocol="TCP",
        event_timestamp=now,
        raw_features={},
        status="processed",
    )
    e2 = NetworkEvent(
        event_uid="valid-hist-2",
        source_type="csv",
        source_ip=target_ip,
        destination_ip="10.0.0.20",
        destination_port=443,
        protocol="TCP",
        event_timestamp=now,
        raw_features={},
        status="processed",
    )
    # Current event already persisted in DB
    e_cur = NetworkEvent(
        event_uid="valid-hist-cur",
        source_type="csv",
        source_ip=target_ip,
        destination_ip="10.0.0.20",
        destination_port=80,
        protocol="TCP",
        event_timestamp=now,
        raw_features={},
        status="processed",
    )
    db.add_all([e1, e2, e_cur])
    db.flush()

    db.add_all([
        DetectionResult(
            event_id=e1.id,
            model_name="cicids2017_xgb_200k_clean",
            model_version="1.0.0",
            is_malicious=True,
            predicted_label="DDoS",
            attack_category="DDoS",
            confidence=0.90,
            class_probabilities={},
            inference_time_ms=1.0,
        ),
        DetectionResult(
            event_id=e2.id,
            model_name="cicids2017_xgb_200k_clean",
            model_version="1.0.0",
            is_malicious=False,
            predicted_label="BENIGN",
            attack_category="Benign",
            confidence=0.95,
            class_probabilities={},
            inference_time_ms=1.0,
        ),
        # Current event's own malicious detection must be excluded from prior_malicious_records
        DetectionResult(
            event_id=e_cur.id,
            model_name="cicids2017_xgb_200k_clean",
            model_version="1.0.0",
            is_malicious=True,
            predicted_label="DDoS",
            attack_category="DDoS",
            confidence=0.80,
            class_probabilities={},
            inference_time_ms=1.0,
        ),
    ])
    db.commit()

    det = {
        "model_name": "cicids2017_xgb_200k_clean",
        "predicted_label": "DDoS",
        "attack_category": "DDoS",
        "is_malicious": True,
        "confidence": 0.80,
        "low_feature_coverage": False,
    }
    inv = ThreatInvestigationAgent().run(
        event={
            "id": e_cur.id,
            "source_ip": target_ip,
            "destination_ip": "10.0.0.20",
            "destination_port": 80,
            "protocol": "TCP",
        },
        detection=det,
        db=db,
    )
    hist = inv["historical_event_patterns"]
    assert hist["correlation_available"] is True
    assert hist["correlation_key"] == f"source_ip={target_ip}"
    assert hist["total_matching_records"] == 3
    assert hist["prior_events_excluding_current"] == 2
    assert hist["prior_malicious_records"] == 1

    risk = RiskAssessmentAgent().run(detection=det, investigation=inv)
    bd = risk["score_breakdown"]
    # 2 prior events * 4.0 + 1 prior malicious * 2.0 = 10.0
    assert bd["frequency_component"] == 10.0
    # 36.0 (conf) + 35.0 (DDoS) + 10.0 (freq) = 81.0
    assert risk["risk_score"] == 81.0
    hist_comp = next(c for c in bd["components"] if c["name"] == "historical_evidence")
    assert "2 prior event(s) (excluding current)" in hist_comp["basis"]
    assert "1 prior malicious record(s)" in hist_comp["basis"]


def test_portscan_evidence_does_not_infer_solely_from_port_22(isolated_db):
    """PortScan investigation must note multi-feature ML flow basis, not destination port 22 alone."""
    inv = ThreatInvestigationAgent().run(
        event={
            "source_ip": "198.51.100.5",
            "destination_ip": "10.0.0.15",
            "destination_port": 22,
            "protocol": "TCP",
            "raw_features": {"Destination Port": 22, "Flow Duration": 500, "SYN Flag Count": 1},
        },
        detection={
            "model_name": "cicids2017_xgb_200k_clean",
            "predicted_label": "PortScan",
            "attack_category": "Port Scanning",
            "is_malicious": True,
            "confidence": 0.85,
        },
        db=isolated_db,
    )
    inferred = inv["inferred_findings"]
    assert "not inferred solely from destination port" in inferred["inference_basis"]
    assert inferred["portscan_flow_evidence"]["Flow Duration"] == 500


def test_risk_agent_recalculates_zero_frequency_on_inconsistent_placeholder_counts():
    """Even if legacy investigation payload has nonzero counts for a placeholder IP, RiskAgent awards 0.0."""
    det = {
        "model_name": "cicids2017_xgb_200k_clean",
        "predicted_label": "PortScan",
        "attack_category": "Port Scanning",
        "is_malicious": True,
        "confidence": 0.960719,
        "low_feature_coverage": False,
    }
    stale_inv = {
        "source_ip": "Not Available",
        "repeated_pattern_count": 177,
        "prior_malicious_count": 162,
        "historical_event_patterns": {
            "historical_events_from_source_ip": 177,
            "prior_malicious_detections_for_source_ip": 162,
        },
    }
    risk = RiskAssessmentAgent().run(detection=det, investigation=stale_inv)
    assert risk["score_breakdown"]["frequency_component"] == 0.0
    # 0.960719 * 45 (43.23) + Port Scanning (18.0) + 0.0 = 61.23 (Medium)
    assert risk["risk_score"] == 61.23
    assert risk["risk_level"] == "Medium"
