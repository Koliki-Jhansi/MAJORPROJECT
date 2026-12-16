"""Tests for read-only Threat Detection summary, listing, and 11-section detail endpoints."""

from datetime import datetime, timezone
import sys
from pathlib import Path

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from database.connection import Base, get_db  # noqa: E402
from database.models import (  # noqa: E402
    DetectionResult,
    Incident,
    Investigation,
    NetworkEvent,
    ResponseAction,
    RiskAssessment,
)
from main import app  # noqa: E402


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

    def override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    db = TestingSessionLocal()
    try:
        yield db
    finally:
        db.close()
        app.dependency_overrides.clear()
        Base.metadata.drop_all(bind=engine)


def _auth_header(client: TestClient, username: str) -> dict[str, str]:
    reg = client.post(
        "/api/auth/register",
        json={
            "username": username,
            "email": f"{username}@example.edu",
            "password": "StrongPassword123",
            "role": "analyst",
        },
    )
    assert reg.status_code == 201, reg.text
    resp = client.post(
        "/api/auth/login",
        json={"username_or_email": username, "password": "StrongPassword123"},
    )
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def test_list_classified_threats_excludes_benign_and_deduplicates(isolated_db):
    """Verify /api/ml/threats counts distinct classified events and lists only malicious threats."""
    db = isolated_db
    client = TestClient(app)
    headers = _auth_header(client, "threat_analyst")
    now = datetime.now(timezone.utc)

    evt_ddos = NetworkEvent(
        event_uid="threat-ddos-1",
        source_type="csv",
        source_ip="203.0.113.10",
        destination_ip="10.0.0.5",
        source_port=55555,
        destination_port=80,
        protocol="TCP",
        event_timestamp=now,
        raw_features={"Destination Port": 80, "Flow Duration": 50000},
        status="processed",
    )
    evt_benign = NetworkEvent(
        event_uid="threat-benign-1",
        source_type="csv",
        source_ip="10.0.0.15",
        destination_ip="10.0.0.25",
        source_port=44444,
        destination_port=443,
        protocol="TCP",
        event_timestamp=now,
        raw_features={"Destination Port": 443},
        status="processed",
    )
    evt_uneval = NetworkEvent(
        event_uid="threat-uneval-1",
        source_type="csv",
        source_ip="10.0.0.16",
        destination_ip="10.0.0.26",
        source_port=44445,
        destination_port=22,
        protocol="TCP",
        event_timestamp=now,
        raw_features={},
        status="ingested",
    )
    db.add_all([evt_ddos, evt_benign, evt_uneval])
    db.flush()

    # Two DetectionResult rows on evt_ddos to verify deduplication by latest DetectionResult
    det_old = DetectionResult(
        event_id=evt_ddos.id,
        model_name="cicids2017_xgb_200k_clean",
        model_version="1.0.0",
        is_malicious=True,
        predicted_label="DDoS",
        attack_category="DDoS",
        confidence=0.80,
        class_probabilities={"DDoS": 0.80},
        inference_time_ms=1.5,
    )
    det_latest = DetectionResult(
        event_id=evt_ddos.id,
        model_name="cicids2017_xgb_200k_clean",
        model_version="1.0.0",
        is_malicious=True,
        predicted_label="DDoS",
        attack_category="DDoS",
        confidence=0.95,
        class_probabilities={"DDoS": 0.95},
        inference_time_ms=1.8,
    )
    det_benign = DetectionResult(
        event_id=evt_benign.id,
        model_name="cicids2017_xgb_200k_clean",
        model_version="1.0.0",
        is_malicious=False,
        predicted_label="BENIGN",
        attack_category="Benign",
        confidence=0.99,
        class_probabilities={"BENIGN": 0.99},
        inference_time_ms=1.2,
    )
    db.add_all([det_old, det_latest, det_benign])
    db.flush()

    risk = RiskAssessment(
        detection_id=det_latest.id,
        risk_score=88.5,
        risk_level="Critical",
        score_breakdown={"ml_confidence_score": 45.0, "attack_severity_score": 43.5},
        explanation="High confidence DDoS prediction.",
    )
    db.add(risk)
    db.flush()

    inc = Incident(
        incident_uid="INC-THREAT-001",
        event_id=evt_ddos.id,
        risk_assessment_id=risk.id,
        title="DDoS Flood",
        attack_category="DDoS",
        severity="Critical",
        status="pending_approval",
        summary="DDoS detected.",
        report_json={},
    )
    db.add(inc)
    db.flush()

    act = ResponseAction(
        incident_id=inc.id,
        action_type="rate_limit_traffic",
        target_ip="203.0.113.10",
        policy_allowed=True,
        policy_reason="Pending admin approval.",
        simulation_mode=True,
        requires_approval=True,
        approval_status="pending",
        execution_status="pending",
        details={},
    )
    db.add(act)
    db.commit()

    resp = client.get("/api/ml/threats", headers=headers)
    assert resp.status_code == 200, resp.text
    data = resp.json()

    assert data["summary"]["total_classified_events"] == 2
    assert data["summary"]["malicious_events"] == 1
    assert data["summary"]["critical_threats"] == 1
    assert data["summary"]["high_threats"] == 0
    assert data["summary"]["medium_threats"] == 0
    assert data["summary"]["low_threats"] == 0

    assert data["total"] == 1
    assert len(data["items"]) == 1
    item = data["items"][0]
    assert item["event_id"] == evt_ddos.id
    assert item["attack_type"] == "DDoS"
    assert item["severity"] == "Critical"
    assert item["risk_score"] == 88.5
    assert item["current_status"] == "Pending Approval"


def test_get_classified_threat_detail_11_sections_and_benign_404(isolated_db):
    """Verify /api/ml/threats/{event_id} returns 11 plain-English sections and rejects benign events."""
    db = isolated_db
    client = TestClient(app)
    headers = _auth_header(client, "threat_detail_analyst")
    now = datetime.now(timezone.utc)

    evt_bf = NetworkEvent(
        event_uid="threat-bf-1",
        source_type="csv",
        source_ip="198.51.100.77",
        destination_ip="10.0.0.10",
        source_port=40001,
        destination_port=22,
        protocol="TCP",
        event_timestamp=now,
        raw_features={"Destination Port": 22, "Flow Duration": 12000},
        status="processed",
    )
    evt_benign = NetworkEvent(
        event_uid="threat-benign-2",
        source_type="csv",
        source_ip="10.0.0.20",
        destination_ip="10.0.0.30",
        source_port=50001,
        destination_port=443,
        protocol="TCP",
        event_timestamp=now,
        raw_features={"Destination Port": 443},
        status="processed",
    )
    db.add_all([evt_bf, evt_benign])
    db.flush()

    det_bf = DetectionResult(
        event_id=evt_bf.id,
        model_name="cicids2017_xgb_200k_clean",
        model_version="1.0.0",
        is_malicious=True,
        predicted_label="SSH-Patator",
        attack_category="Brute Force",
        confidence=0.91,
        class_probabilities={"SSH-Patator": 0.91},
        inference_time_ms=1.4,
    )
    det_benign = DetectionResult(
        event_id=evt_benign.id,
        model_name="cicids2017_xgb_200k_clean",
        model_version="1.0.0",
        is_malicious=False,
        predicted_label="BENIGN",
        attack_category="Benign",
        confidence=0.98,
        class_probabilities={"BENIGN": 0.98},
        inference_time_ms=1.1,
    )
    db.add_all([det_bf, det_benign])
    db.flush()

    inv = Investigation(
        event_id=evt_bf.id,
        detection_id=det_bf.id,
        source_ip="198.51.100.77",
        destination_ip="10.0.0.10",
        repeated_pattern_count=4,
        evidence={"observed_evidence": {"destination_port": 22}},
        unavailable_data=["Packet payload"],
        summary="Repeated SSH connection pattern observed.",
    )
    risk = RiskAssessment(
        detection_id=det_bf.id,
        risk_score=72.0,
        risk_level="High",
        score_breakdown={"ml_confidence_score": 40.0, "attack_severity_score": 32.0},
        explanation="High-risk brute-force prediction.",
    )
    db.add_all([inv, risk])
    db.commit()

    # Benign event must return 404
    ben_resp = client.get(f"/api/ml/threats/{evt_benign.id}", headers=headers)
    assert ben_resp.status_code == 404

    # Malicious event must return all 11 sections
    resp = client.get(f"/api/ml/threats/{evt_bf.id}", headers=headers)
    assert resp.status_code == 200, resp.text
    detail = resp.json()

    assert "Brute-Force" in detail["threat_overview"]["attack_name"]
    assert "198.51.100.77" in detail["what_happened"]
    assert detail["source_and_destination"]["destination_port"] == 22
    assert detail["severity"] == "High"
    assert detail["risk_assessment"]["risk_score"] == 72.0
    assert detail["ml_detection_result"]["predicted_class"] == "SSH-Patator"
    assert detail["detection_evidence"]["historical_evidence"]["repeated_pattern_count"] == 4
    assert "authentication" in " ".join(detail["recommended_response"]["steps"]).lower()
    assert detail["response_status"]["simulation_mode"] is True
    assert any("not an independently verified attack" in obs for obs in detail["important_observations"])
    assert any("Incomplete telemetry" in obs for obs in detail["important_observations"])


def test_response_guide_for_malicious_benign_and_manual(isolated_db):
    """Verify /api/ml/response-guide/{id} and /manual return 6-section guides safely."""
    db = isolated_db
    client = TestClient(app)
    headers = _auth_header(client, "guide_analyst")
    now = datetime.now(timezone.utc)

    evt_ddos = NetworkEvent(
        event_uid="guide-ddos-1",
        source_type="csv",
        source_ip="0.0.0.0",
        destination_ip="0.0.0.0",
        source_port=None,
        destination_port=80,
        protocol="TCP",
        event_timestamp=now,
        raw_features={"Destination Port": 80},
        status="processed",
    )
    evt_benign = NetworkEvent(
        event_uid="guide-benign-1",
        source_type="csv",
        source_ip="10.0.0.10",
        destination_ip="10.0.0.20",
        source_port=51111,
        destination_port=443,
        protocol="TCP",
        event_timestamp=now,
        raw_features={"Destination Port": 443},
        status="processed",
    )
    db.add_all([evt_ddos, evt_benign])
    db.flush()

    det_ddos = DetectionResult(
        event_id=evt_ddos.id,
        model_name="cicids2017_xgb_200k_clean",
        model_version="1.0.0",
        is_malicious=True,
        predicted_label="DDoS",
        attack_category="DDoS",
        confidence=0.94,
        class_probabilities={"DDoS": 0.94},
        inference_time_ms=1.5,
    )
    det_benign = DetectionResult(
        event_id=evt_benign.id,
        model_name="cicids2017_xgb_200k_clean",
        model_version="1.0.0",
        is_malicious=False,
        predicted_label="BENIGN",
        attack_category="Benign",
        confidence=0.99,
        class_probabilities={"BENIGN": 0.99},
        inference_time_ms=1.1,
    )
    db.add_all([det_ddos, det_benign])
    db.commit()

    # Malicious DDoS guide: 0.0.0.0 must be presented as Not Available
    r_ddos = client.get(f"/api/ml/response-guide/{evt_ddos.id}", headers=headers)
    assert r_ddos.status_code == 200, r_ddos.text
    g_ddos = r_ddos.json()
    assert g_ddos["record_source"] == "database"
    assert g_ddos["is_benign"] is False
    assert g_ddos["attack_information"]["source_ip"] == "Not Available"
    assert g_ddos["attack_information"]["destination_ip"] == "Not Available"
    assert "DDoS" in g_ddos["attack_information"]["attack_name"]
    assert len(g_ddos["what_should_we_do"]) >= 4
    assert any("Not Available" in obs for obs in g_ddos["important_observations"])

    # Benign guide: must not recommend containment
    r_ben = client.get(f"/api/ml/response-guide/{evt_benign.id}", headers=headers)
    assert r_ben.status_code == 200, r_ben.text
    g_ben = r_ben.json()
    assert g_ben["is_benign"] is True
    assert "not recommended" in g_ben["why_is_it_dangerous"].lower()

    # Manual 77-feature detection: incomplete data must be rejected (422) with missing_features
    r_incomplete = client.post(
        "/api/ml/response-guide/manual",
        headers=headers,
        json={
            "features": {"Destination Port": 80, "Flow Duration": 1000},
            "source_ip": "198.51.100.12",
            "destination_ip": "10.0.0.40",
            "protocol": "TCP",
            "destination_port": 80,
        },
    )
    assert r_incomplete.status_code == 422, r_incomplete.text
    inc_detail = r_incomplete.json()["detail"]
    assert inc_detail["populated_feature_count"] == 2
    assert inc_detail["total_feature_count"] == 77
    assert len(inc_detail["missing_features"]) == 75

    # Manual 77-feature detection: valid full feature vector runs XGBoost once without DB writes
    from ml.predict import load_trained_bundle

    bundle = load_trained_bundle()
    cols = list(bundle["feature_columns"])
    medians = [float(v) for v in bundle["imputer"].statistics_]
    full_features = dict(zip(cols, medians))

    r_manual = client.post(
        "/api/ml/response-guide/manual",
        headers=headers,
        json={
            "features": full_features,
            "source_ip": "198.51.100.12",
            "destination_ip": "10.0.0.40",
            "protocol": "TCP",
            "destination_port": 443,
        },
    )
    assert r_manual.status_code == 200, r_manual.text
    g_man = r_manual.json()
    assert g_man["record_source"] == "manual_detection"
    assert g_man["attack_information"]["event_id"] is None
    assert g_man["attack_information"]["ml_confidence"] is not None
    assert db.query(NetworkEvent).count() == 2  # No DB records created

    # Manual CSV upload with 77 features
    csv_header = ",".join(["Source IP", "Destination IP", "Protocol"] + cols)
    csv_row = ",".join(["203.0.113.99", "10.0.0.50", "TCP"] + [str(v) for v in medians])
    r_csv = client.post(
        "/api/ml/response-guide/manual-csv",
        headers=headers,
        files={"file": ("manual_flow.csv", f"{csv_header}\n{csv_row}\n".encode("utf-8"), "text/csv")},
    )
    assert r_csv.status_code == 200, r_csv.text
    assert r_csv.json()["record_source"] == "manual_detection"
    assert r_csv.json()["attack_information"]["source_ip"] == "203.0.113.99"
    assert db.query(NetworkEvent).count() == 2  # Still no DB records created
