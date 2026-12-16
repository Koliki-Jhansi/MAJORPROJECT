"""Phase 10: Design A (Dual-Track Evidence + Conflict Escalation) Regression Tests."""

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

from database.connection import Base, get_db  # noqa: E402
from database.models import Incident  # noqa: E402
from main import app  # noqa: E402
from ml.predict import load_trained_bundle  # noqa: E402
from orchestrator.workflow import execute_and_persist_workflow  # noqa: E402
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
        Base.metadata.drop_all(bind=engine)


def _auth_header(client: TestClient, username: str, role: str) -> dict[str, str]:
    reg = client.post(
        "/api/auth/register",
        json={"username": username, "email": f"{username}@example.edu", "password": "StrongPassword123", "role": role},
    )
    assert reg.status_code == 201, reg.text
    resp = client.post("/api/auth/login", json={"username_or_email": username, "password": "StrongPassword123"})
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def test_phase10_normal_benign_and_untrusted_provenance_spoofing(isolated_db):
    """1 & 7: Normal benign event without IDS evidence and spoofed API/CSV provenance both short-circuit cleanly."""
    db = isolated_db
    bundle = load_trained_bundle()
    medians = bundle["imputer"].statistics_
    full_benign = {col: float(val) for col, val in zip(bundle["feature_columns"], medians)}

    # 1. Normal benign without IDS evidence
    res_benign = execute_and_persist_workflow(
        raw_event={
            "source_ip": "10.0.0.10",
            "destination_ip": "10.0.0.20",
            "destination_port": 443,
            "protocol": "TCP",
            "raw_features": full_benign,
        },
        db=db,
        source_type="api",
    )
    assert res_benign["detection"]["is_malicious"] is False
    assert res_benign["investigation"] is None
    assert [e["agent_name"] for e in res_benign["execution_logs"]] == ["MonitoringAgent", "DetectionAgent"]

    # 7. Untrusted CSV/API provenance spoofing
    res_spoof = execute_and_persist_workflow(
        raw_event={
            "source_ip": "198.51.100.77",
            "destination_ip": "10.0.0.20",
            "destination_port": 80,
            "protocol": "TCP",
            "label_provenance": "ids_alert",
            "raw_features": {"Destination Port": 80},
        },
        db=db,
        source_type="csv",
    )
    assert res_spoof["detection"]["is_malicious"] is False
    assert res_spoof["investigation"] is None
    assert [e["agent_name"] for e in res_spoof["execution_logs"]] == ["MonitoringAgent", "DetectionAgent"]


def test_phase10_malicious_ml_without_ids_preserves_existing_scoring(isolated_db, monkeypatch):
    """2: Malicious ML event without IDS evidence preserves existing ML risk formula and has no IDS conflict."""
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
            "confidence": 0.90,
            "class_probabilities": {"DDoS": 0.90, "BENIGN": 0.10},
            "inference_time_ms": 1.1,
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
            "source_ip": "93.184.216.34",
            "destination_ip": "10.0.0.15",
            "destination_port": 80,
            "protocol": "TCP",
            "raw_features": {"Destination Port": 80},
        },
        db=db,
        source_type="csv",
    )
    risk = res["risk_assessment"]
    # 0.90 * 45 + 35 (DDoS) = 75.5 -> High
    assert risk["risk_score"] == 75.5
    assert risk["risk_level"] == "High"
    assert risk["ml_risk_score"] == 75.5
    assert risk["ml_risk_level"] == "High"
    assert risk["ml_confidence_reliable"] is True
    assert risk["ml_ids_conflict"] is False
    assert risk["human_review_required"] is False
    assert risk["ids_evidence"]["ids_alert_present"] is False


def test_phase10_suricata_and_wazuh_conflict_escalation_api_and_rbac(isolated_db):
    """3, 4, 5, 8, 9, 10: Suricata & Wazuh IDS alerts with ML BENIGN trigger conflict, human review, API separation & RBAC."""
    db = isolated_db
    client = TestClient(app)
    analyst_headers = _auth_header(client, "p10_analyst", "analyst")
    admin_headers = _auth_header(client, "p10_admin", "admin")
    ts = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()

    # 3 & 5: Suricata high-severity alert (severity=1, 6/77 features -> ML BENIGN)
    suri_ev = parse_suricata_eve_records(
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
                    "severity": 1,
                    "category": "Attempted Information Leak",
                },
                "flow": {"age": 12, "pkts_toserver": 15, "pkts_toclient": 10, "bytes_toserver": 1800, "bytes_toclient": 1200},
            }
        ]
    )[0]
    suri_res = execute_and_persist_workflow(raw_event=suri_ev, db=db, source_type="suricata")

    suri_risk = suri_res["risk_assessment"]
    assert suri_risk["ml_risk_score"] == 0.0
    assert suri_risk["ml_risk_level"] == "Low"
    assert suri_risk["ml_confidence_reliable"] is False
    assert suri_risk["low_feature_coverage"] is True
    assert suri_risk["populated_feature_count"] == 6
    assert suri_risk["ml_ids_conflict"] is True
    assert suri_risk["human_review_required"] is True
    assert suri_risk["ids_evidence"]["ids_alert_present"] is True
    assert suri_risk["ids_evidence"]["alert"]["signature_id"] == 2001219
    assert suri_risk["ids_evidence"]["alert"]["severity"] == 1

    # 8: Conflict propagation to ResponseAgent -> notify_admin, pending human review, no auto-containment
    suri_resp = suri_res["response_action"]
    assert suri_resp["action_type"] == "notify_admin"
    assert suri_resp["approval_status"] == "pending"
    assert suri_resp["execution_status"] == "pending"
    assert suri_resp["simulation_mode"] is True
    assert suri_resp["details"]["is_actual_containment"] is False
    assert suri_resp["details"]["ml_ids_conflict"] is True
    assert suri_resp["details"]["human_review_required"] is True

    # 9: Reporting and API evidence separation
    inc_id = suri_res["incident_id"]
    detail = client.get(f"/api/incidents/{inc_id}", headers=analyst_headers)
    assert detail.status_code == 200, detail.text
    body = detail.json()
    assert body["status"] == "pending_approval"
    assert body["evidence_assessment"]["ml_evidence"]["ml_confidence_reliable"] is False
    assert body["evidence_assessment"]["ids_evidence"]["alert"]["signature_id"] == 2001219
    assert body["evidence_assessment"]["evidence_conflict"]["ml_ids_conflict"] is True
    assert body["evidence_assessment"]["evidence_conflict"]["human_review_required"] is True
    assert "not treated as harmless" in body["summary"].lower()

    # 10: Analyst cannot approve; Admin can approve simulated action
    analyst_approve = client.post(
        f"/api/incidents/{inc_id}/approve",
        headers=analyst_headers,
        json={"reason": "Analyst attempt"},
    )
    assert analyst_approve.status_code == 403

    admin_approve = client.post(
        f"/api/incidents/{inc_id}/approve",
        headers=admin_headers,
        json={"reason": "Admin verified Suricata severity=1 alert"},
    )
    assert admin_approve.status_code == 200, admin_approve.text
    assert admin_approve.json()["incident_status"] == "simulated_response"
    assert admin_approve.json()["is_actual_containment"] is False

    # 4: Wazuh high-level alert (rule.level=12, 1/77 features -> ML BENIGN)
    wz_ev = normalize_wazuh_alerts(
        [
            {
                "id": "1710000200.55555",
                "timestamp": ts,
                "rule": {
                    "id": "5712",
                    "description": "SSHD brute force trying to get access to the system",
                    "level": 12,
                    "groups": ["syslog", "sshd", "authentication_failures"],
                    "mitre": {"id": ["T1110"], "tactic": ["Credential Access"]},
                },
                "agent": {"id": "009", "name": "bastion-01"},
                "data": {"srcip": "93.184.216.34", "dstip": "10.0.0.15", "dstport": "22", "protocol": "tcp"},
            }
        ]
    )[0]
    wz_res = execute_and_persist_workflow(raw_event=wz_ev, db=db, source_type="wazuh")
    wz_risk = wz_res["risk_assessment"]
    assert wz_risk["ml_ids_conflict"] is True
    assert wz_risk["human_review_required"] is True
    assert wz_risk["ml_confidence_reliable"] is False
    assert wz_risk["ids_evidence"]["rule"]["id"] == "5712"
    assert wz_risk["ids_evidence"]["rule"]["level"] == 12
    assert wz_res["response_action"]["approval_status"] == "pending"
    assert db.get(Incident, wz_res["incident_id"]).report_json["evidence_conflict"]["ml_ids_conflict"] is True


def test_phase10_malicious_ml_with_ids_evidence_has_no_conflict(isolated_db, monkeypatch):
    """6: When both ML predicts malicious and trusted IDS alert exists, ml_ids_conflict=False and both tracks are preserved."""
    db = isolated_db
    monkeypatch.setattr(
        "agents.detection_agent.predict_event",
        lambda features, model_path=None: {
            "model_name": "frozen_xgb",
            "model_version": "1.0.0",
            "algorithm": "XGBClassifier",
            "predicted_label": "SSH-Patator",
            "attack_category": "Brute Force",
            "is_malicious": True,
            "confidence": 0.91,
            "class_probabilities": {"SSH-Patator": 0.91, "BENIGN": 0.09},
            "inference_time_ms": 1.3,
            "total_feature_count": 77,
            "populated_feature_count": 6,
            "imputed_feature_count": 71,
            "feature_coverage_percentage": 7.79,
            "incomplete_feature_coverage": True,
            "low_feature_coverage": True,
            "feature_coverage_warning": "Low feature coverage (6/77, 7.79%): 71 missing features were median-imputed.",
        },
    )
    ts = (datetime.now(timezone.utc) - timedelta(minutes=3)).isoformat()
    suri_ev = parse_suricata_eve_records(
        [
            {
                "timestamp": ts,
                "event_type": "alert",
                "src_ip": "93.184.216.34",
                "dest_ip": "10.0.0.15",
                "src_port": 54321,
                "dest_port": 22,
                "proto": "tcp",
                "alert": {"signature_id": 2001219, "signature": "ET SCAN Potential SSH Scan", "severity": 2},
                "flow": {"age": 10, "pkts_toserver": 10, "pkts_toclient": 8, "bytes_toserver": 1200, "bytes_toclient": 900},
            }
        ]
    )[0]
    res = execute_and_persist_workflow(raw_event=suri_ev, db=db, source_type="suricata")
    risk = res["risk_assessment"]
    assert risk["ml_ids_conflict"] is False
    assert risk["human_review_required"] is False
    assert risk["ml_confidence_reliable"] is False
    assert risk["ids_evidence"]["ids_alert_present"] is True
    assert risk["ids_evidence"]["alert"]["signature_id"] == 2001219
