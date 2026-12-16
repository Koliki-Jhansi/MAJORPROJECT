"""Phase 8: Hybrid IDS Routing and Feature-Coverage Awareness Regression Tests."""

from datetime import datetime, timedelta, timezone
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

from agents.investigation_agent import ThreatInvestigationAgent  # noqa: E402
from agents.reporting_agent import ReportingLearningAgent  # noqa: E402
from agents.risk_agent import RiskAssessmentAgent  # noqa: E402
from database.connection import Base, get_db  # noqa: E402
from database.models import Incident, User  # noqa: E402
from main import app  # noqa: E402
from ml.predict import load_trained_bundle  # noqa: E402
from orchestrator.workflow import execute_and_persist_workflow  # noqa: E402
from services.auth_service import create_access_token, hash_password  # noqa: E402
from services.suricata_service import parse_suricata_eve_records  # noqa: E402
from services.wazuh_service import normalize_wazuh_alerts  # noqa: E402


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


def _auth_header(client: TestClient, username: str, role: str) -> dict[str, str]:
    reg = client.post(
        "/api/auth/register",
        json={"username": username, "email": f"{username}@example.edu", "password": "StrongPassword123", "role": role},
    )
    assert reg.status_code == 201, reg.text
    resp = client.post("/api/auth/login", json={"username_or_email": username, "password": "StrongPassword123"})
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def test_phase8_benign_and_untrusted_low_coverage_short_circuit(isolated_db):
    """Normal BENIGN, Suricata flow, and spoofed-provenance API events short-circuit after DetectionAgent."""
    db = isolated_db
    bundle = load_trained_bundle()
    medians = bundle["imputer"].statistics_
    full_benign_features = {col: float(val) for col, val in zip(bundle["feature_columns"], medians)}

    # 1. Normal full-feature BENIGN event short-circuits
    benign_res = execute_and_persist_workflow(
        raw_event={
            "source_ip": "10.0.0.10",
            "destination_ip": "10.0.0.20",
            "destination_port": 443,
            "protocol": "TCP",
            "raw_features": full_benign_features,
        },
        db=db,
        source_type="api",
    )
    assert benign_res["detection"]["is_malicious"] is False
    assert benign_res["investigation"] is None
    assert benign_res["incident_uid"] is None
    assert [e["agent_name"] for e in benign_res["execution_logs"]] == ["MonitoringAgent", "DetectionAgent"]

    # 2. Low-coverage BENIGN API event attempting to spoof label_provenance='ids_alert' still short-circuits
    spoof_res = execute_and_persist_workflow(
        raw_event={
            "source_ip": "198.51.100.44",
            "destination_ip": "10.0.0.20",
            "destination_port": 80,
            "protocol": "TCP",
            "label_provenance": "ids_alert",
            "raw_features": {"Destination Port": 80},
        },
        db=db,
        source_type="api",
    )
    assert spoof_res["detection"]["is_malicious"] is False
    assert spoof_res["detection"]["low_feature_coverage"] is True
    assert spoof_res["investigation"] is None
    assert [e["agent_name"] for e in spoof_res["execution_logs"]] == ["MonitoringAgent", "DetectionAgent"]

    # 3. Suricata EVE flow (not alert) predicted BENIGN also short-circuits
    ts = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
    flow_rec = parse_suricata_eve_records(
        [
            {
                "timestamp": ts,
                "event_type": "flow",
                "src_ip": "192.168.1.50",
                "dest_ip": "93.184.216.34",
                "src_port": 49152,
                "dest_port": 443,
                "proto": "TCP",
                "flow": {"age": 45, "pkts_toserver": 8, "pkts_toclient": 9, "bytes_toserver": 950, "bytes_toclient": 3400},
            }
        ]
    )[0]
    flow_res = execute_and_persist_workflow(raw_event=flow_rec, db=db, source_type="suricata")
    assert flow_res["detection"]["is_malicious"] is False
    assert flow_res["investigation"] is None
    assert [e["agent_name"] for e in flow_res["execution_logs"]] == ["MonitoringAgent", "DetectionAgent"]


def test_phase8_malicious_ml_event_follows_full_workflow(isolated_db, monkeypatch):
    """Malicious ML detections follow the full 6-agent workflow."""
    db = isolated_db
    monkeypatch.setattr(
        "agents.detection_agent.predict_event",
        lambda features, model_path=None: {
            "model_name": "frozen_xgb",
            "model_version": "1.0.0",
            "algorithm": "XGBClassifier",
            "predicted_label": "DDoS",
            "attack_category": "DDoS",
            "is_malicious": True,
            "confidence": 0.94,
            "class_probabilities": {"DDoS": 0.94, "BENIGN": 0.06},
            "inference_time_ms": 1.2,
            "total_feature_count": 77,
            "populated_feature_count": 77,
            "imputed_feature_count": 0,
            "feature_coverage_percentage": 100.0,
            "incomplete_feature_coverage": False,
            "low_feature_coverage": False,
            "feature_coverage_warning": None,
        },
    )
    res = execute_and_persist_workflow(
        raw_event={
            "source_ip": "203.0.113.50",
            "destination_ip": "10.0.0.10",
            "destination_port": 80,
            "protocol": "TCP",
            "raw_features": {"Destination Port": 80},
        },
        db=db,
        source_type="csv",
    )
    assert res["detection"]["is_malicious"] is True
    assert res["incident_uid"] is not None
    assert [e["agent_name"] for e in res["execution_logs"]] == [
        "MonitoringAgent",
        "DetectionAgent",
        "InvestigationAgent",
        "RiskAgent",
        "ResponseAgent",
        "ReportingAgent",
    ]


def test_phase8_suricata_and_wazuh_ids_alerts_reach_investigation_and_propagate_coverage(isolated_db):
    """Trusted Suricata & Wazuh IDS alerts predicted BENIGN still reach Investigation, Risk, Response, and Reporting."""
    db = isolated_db
    ts = (datetime.now(timezone.utc) - timedelta(minutes=8)).isoformat()

    # Suricata IDS alert (6/77 -> frozen model predicts BENIGN, but label_provenance='ids_alert')
    suricata_alert = parse_suricata_eve_records(
        [
            {
                "timestamp": ts,
                "event_type": "alert",
                "src_ip": "93.184.216.34",
                "dest_ip": "10.0.0.15",
                "src_port": 54321,
                "dest_port": 22,
                "proto": "tcp",
                "alert": {
                    "action": "allowed",
                    "gid": 1,
                    "signature_id": 2001219,
                    "rev": 20,
                    "signature": "ET SCAN Potential SSH Scan",
                    "severity": 2,
                },
                "flow": {"age": 12, "pkts_toserver": 15, "pkts_toclient": 10, "bytes_toserver": 1800, "bytes_toclient": 1200},
            }
        ]
    )[0]
    suri_res = execute_and_persist_workflow(raw_event=suricata_alert, db=db, source_type="suricata")
    assert suri_res["detection"]["is_malicious"] is False
    assert suri_res["detection"]["low_feature_coverage"] is True
    assert suri_res["detection"]["populated_feature_count"] == 6
    assert [e["agent_name"] for e in suri_res["execution_logs"]] == [
        "MonitoringAgent",
        "DetectionAgent",
        "InvestigationAgent",
        "RiskAgent",
        "ResponseAgent",
        "ReportingAgent",
    ]
    assert suri_res["incident_uid"] is not None

    # Investigation receives the exact feature_coverage_warning and coverage counts
    inv_inf = suri_res["investigation"]["evidence"]["inferred_findings"]
    assert inv_inf["feature_coverage_warning"] == suri_res["detection"]["feature_coverage_warning"]
    assert inv_inf["coverage_warning"] == suri_res["detection"]["feature_coverage_warning"]
    assert inv_inf["populated_feature_count"] == 6
    assert inv_inf["total_feature_count"] == 77
    assert inv_inf["feature_coverage_percentage"] == suri_res["detection"]["feature_coverage_percentage"]
    assert any("6/77" in item for item in suri_res["investigation"]["unavailable_data"])

    # Risk explanation identifies low-coverage uncertainty and distinguishes IDS evidence
    risk_expl = suri_res["risk_assessment"]["explanation"]
    assert "low feature coverage" in risk_expl.lower()
    assert "not reliable" in risk_expl.lower()
    assert "ids_alert" in risk_expl.lower()
    assert suri_res["risk_assessment"]["score_breakdown"]["low_feature_coverage"] is True
    assert suri_res["risk_assessment"]["score_breakdown"]["ids_alert_present"] is True

    # Reporting preserves coverage metadata and distinguishes IDS alert from ML prediction
    suri_inc = db.get(Incident, suri_res["incident_id"])
    assert suri_inc is not None
    rep_det = suri_inc.report_json["detection"]
    assert rep_det["populated_feature_count"] == 6
    assert rep_det["total_feature_count"] == 77
    assert rep_det["feature_coverage_percentage"] == suri_res["detection"]["feature_coverage_percentage"]
    assert rep_det["low_feature_coverage"] is True
    assert rep_det["feature_coverage_warning"] == suri_res["detection"]["feature_coverage_warning"]
    assert rep_det["label_provenance"] == "ids_alert"
    assert rep_det["predicted_label"] == suri_res["detection"]["predicted_label"]
    assert rep_det["confidence"] == suri_res["detection"]["confidence"]
    assert "ids_alert" in suri_inc.summary.lower()

    # Simulation safety remains intact
    assert suri_res["response_action"]["simulation_mode"] is True
    assert suri_res["response_action"]["details"]["is_actual_containment"] is False

    # Wazuh IDS alert (1/77 -> frozen model predicts BENIGN, but label_provenance='ids_alert')
    wazuh_alert = normalize_wazuh_alerts(
        [
            {
                "id": "1710000100.99999",
                "timestamp": (datetime.now(timezone.utc) - timedelta(minutes=6)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "rule": {"id": "5710", "description": "Attempt to login using a non-existent user", "level": 5},
                "agent": {"id": "007", "name": "linux-web-01"},
                "data": {"srcip": "93.184.216.34", "dstip": "10.0.0.15", "dstport": "22", "protocol": "tcp"},
            }
        ]
    )[0]
    wz_res = execute_and_persist_workflow(raw_event=wazuh_alert, db=db, source_type="wazuh")
    assert wz_res["detection"]["is_malicious"] is False
    assert wz_res["detection"]["populated_feature_count"] == 1
    assert [e["agent_name"] for e in wz_res["execution_logs"]] == [
        "MonitoringAgent",
        "DetectionAgent",
        "InvestigationAgent",
        "RiskAgent",
        "ResponseAgent",
        "ReportingAgent",
    ]
    wz_inc = db.get(Incident, wz_res["incident_id"])
    assert wz_inc is not None
    assert wz_inc.report_json["detection"]["label_provenance"] == "ids_alert"
    assert wz_inc.report_json["detection"]["populated_feature_count"] == 1


def test_phase8_direct_agent_compatibility_and_rbac(isolated_db):
    """Verify backward-compatible coverage_warning handling and RBAC on /api/agents/run."""
    inv = ThreatInvestigationAgent().run(
        event={"source_ip": "93.184.216.34", "destination_ip": "10.0.0.5", "source_type": "suricata", "label_provenance": "ids_alert"},
        detection={
            "attack_category": "Port Scanning",
            "confidence": 0.85,
            "low_feature_coverage": True,
            "coverage_warning": "Legacy warning key",
        },
        db=None,
    )
    assert inv["evidence"]["inferred_findings"]["feature_coverage_warning"] == "Legacy warning key"

    risk = RiskAssessmentAgent().run(
        detection={
            "is_malicious": True,
            "attack_category": "Port Scanning",
            "confidence": 0.85,
            "low_feature_coverage": True,
            "populated_feature_count": 6,
            "total_feature_count": 77,
            "label_provenance": "ids_alert",
        },
        investigation=inv,
    )
    assert "low feature coverage" in risk["explanation"].lower()
    assert "ids_alert" in risk["explanation"].lower()

    rep = ReportingLearningAgent().run(
        incident_uid="INC-P8TEST",
        event={"source_type": "suricata", "source_ip": "93.184.216.34", "destination_ip": "10.0.0.5", "label_provenance": "ids_alert"},
        detection={
            "model_name": "xgb",
            "algorithm": "XGBClassifier",
            "predicted_label": "PortScan",
            "attack_category": "Port Scanning",
            "is_malicious": True,
            "confidence": 0.85,
            "populated_feature_count": 6,
            "total_feature_count": 77,
            "feature_coverage_percentage": 7.79,
            "low_feature_coverage": True,
            "feature_coverage_warning": "6/77 populated",
        },
        investigation=inv,
        risk=risk,
        response={"action_type": "monitor", "approval_status": "auto_approved", "execution_status": "simulated", "simulation_mode": True},
    )
    assert rep["report_json"]["detection"]["feature_coverage_warning"] == "6/77 populated"

    client = TestClient(app)
    viewer = User(
        username="p8_viewer",
        email="p8_viewer@example.edu",
        hashed_password=hash_password("StrongPassword123"),
        role="viewer",
        is_active=True,
    )
    isolated_db.add(viewer)
    isolated_db.commit()
    isolated_db.refresh(viewer)
    viewer_headers = {"Authorization": f"Bearer {create_access_token(str(viewer.id), extra_claims={'role': 'viewer'})}"}
    resp = client.post(
        "/api/agents/run",
        headers=viewer_headers,
        json={"source_type": "api", "raw_event": {"source_ip": "10.0.0.1", "destination_ip": "10.0.0.2"}},
    )
    assert resp.status_code == 403
