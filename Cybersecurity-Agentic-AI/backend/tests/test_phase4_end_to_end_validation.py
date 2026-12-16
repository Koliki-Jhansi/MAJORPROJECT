"""Phase 4 end-to-end system validation tests covering workflow, ML, sensors, RBAC, reports, and migration 002."""

from datetime import datetime, timezone
import importlib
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
from database.models import ApprovalAuditLog, Incident, NetworkEvent  # noqa: E402
from main import app  # noqa: E402
from services.wazuh_service import parse_wazuh_upload_text  # noqa: E402


@pytest.fixture()
def test_db_session():
    """Provide an isolated in-memory SQLite database session."""
    test_engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=test_engine)
    Base.metadata.create_all(bind=test_engine)

    def override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    db = TestingSessionLocal()
    try:
        yield db, test_engine
    finally:
        db.close()
        app.dependency_overrides.clear()
        Base.metadata.drop_all(bind=test_engine)


def _auth_header(client: TestClient, username: str, role: str) -> dict[str, str]:
    client.post(
        "/api/auth/register",
        json={
            "username": username,
            "email": f"{username}@example.edu",
            "password": "StrongPassword123",
            "role": role,
        },
    )
    token = client.post(
        "/api/auth/login",
        json={"username_or_email": username, "password": "StrongPassword123"},
    ).json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def test_phase4_end_to_end_benign_malicious_sensors_and_ui_contracts(test_db_session, monkeypatch):
    """Validate benign/malicious E2E workflow, frozen XGBoost, Suricata/Wazuh parsing, and UI API contracts."""
    db, test_engine = test_db_session
    client = TestClient(app)
    analyst_headers = _auth_header(client, "p4_analyst", "analyst")
    admin_headers = _auth_header(client, "p4_admin", "admin")

    # 1. Migration 002 idempotency check
    m002 = importlib.import_module("database.migrations.002_add_approval_audit_logs")
    assert m002.is_applied(test_engine) is True
    mig_res = m002.upgrade(test_engine)
    assert mig_res["already_applied"] is True
    assert mig_res["table_exists"] is True

    # 2. Benign event path using real frozen XGBoost active_model.joblib (minimal benign-like flow)
    benign_run = client.post(
        "/api/agents/run",
        headers=analyst_headers,
        json={
            "source_type": "api",
            "raw_event": {
                "event_uid": "p4-benign-1",
                "source_ip": "192.168.10.25",
                "destination_ip": "10.0.0.5",
                "destination_port": 443,
                "protocol": "TCP",
                "raw_features": {
                    "Destination Port": 443,
                    "Flow Duration": 5000,
                    "Total Fwd Packets": 2,
                    "Total Backward Packets": 2,
                },
            },
        },
    )
    assert benign_run.status_code == 200
    benign_data = benign_run.json()
    assert benign_data["status"] == "completed"
    assert benign_data["detection"]["model_name"] == "cicids2017_xgb_200k_clean"
    if not benign_data["detection"]["is_malicious"]:
        assert benign_data["incident_id"] is None
        assert len(benign_data["execution_logs"]) == 2  # Monitoring + Detection only

    # 3. Malicious event path (deterministic detection mock to verify all 6 agents + Phase 1-3 contracts)
    from agents.detection_agent import ThreatDetectionAgent

    def fake_malicious_detect(self, event, model_path=None):
        return {
            "model_name": "cicids2017_xgb_200k_clean",
            "model_version": "1.0.0",
            "is_malicious": True,
            "predicted_label": "DDoS",
            "attack_category": "DDoS",
            "confidence": 0.94,
            "class_probabilities": {"DDoS": 0.94, "BENIGN": 0.06},
            "inference_time_ms": 2.5,
            "low_feature_coverage": True,
            "coverage_warning": "Low feature coverage (6/77 features populated).",
        }

    monkeypatch.setattr(ThreatDetectionAgent, "run", fake_malicious_detect)

    mal_payload = {
        "source_type": "suricata",
        "raw_event": {
            "event_uid": "p4-malicious-1",
            "source_ip": "93.184.216.200",
            "destination_ip": "10.0.0.10",
            "source_port": 55555,
            "destination_port": 80,
            "protocol": "TCP",
            "raw_features": {"Destination Port": 80, "Flow Duration": 120000},
        },
    }
    mal_run = client.post("/api/agents/run", headers=analyst_headers, json=mal_payload)
    assert mal_run.status_code == 200
    mal_data = mal_run.json()
    assert mal_data["status"] == "completed"
    assert len(mal_data["execution_logs"]) == 6
    inc_id = mal_data["incident_id"]
    assert inc_id is not None

    # Duplicate event skipped cleanly
    dup_run = client.post("/api/agents/run", headers=analyst_headers, json=mal_payload)
    assert dup_run.status_code == 200
    assert dup_run.json()["is_duplicate"] is True

    # Verify investigation separation & zero-point MITRE risk scoring
    assert mal_data["investigation"]["suggested_mitre_mappings"]["is_confirmed_behavior"] is False
    assert mal_data["risk_assessment"]["score_breakdown"]["mitre_evidence_component"] == 0.0

    # Approve -> simulated_response (never contained) -> Feedback -> Resolve
    assert client.post(f"/api/incidents/{inc_id}/approve", headers=analyst_headers).status_code == 403
    approve = client.post(
        f"/api/incidents/{inc_id}/approve",
        headers=admin_headers,
        json={"reason": "Phase 4 validated simulation."},
    )
    assert approve.status_code == 200
    assert approve.json()["incident_status"] == "simulated_response"
    assert approve.json()["is_actual_containment"] is False

    fb = client.post(
        "/api/feedback",
        headers=analyst_headers,
        json={"incident_id": inc_id, "verdict": "true_positive", "notes": "Verified in Phase 4."},
    )
    assert fb.status_code == 201
    assert fb.json()["retraining_triggered"] is False

    res = client.post(
        f"/api/incidents/{inc_id}/resolve",
        headers=analyst_headers,
        json={"reason": "Closed after Phase 4 verification."},
    )
    assert res.status_code == 200
    assert res.json()["incident_status"] == "resolved"

    # Frontend API contract checks
    stats = client.get("/api/dashboard/stats", headers=analyst_headers).json()
    assert "total_events" in stats and "recent_alerts" in stats
    rep = client.get(f"/api/reports/{inc_id}", headers=analyst_headers).json()
    assert rep["status"] == "resolved"
    assert rep["is_actual_containment"] is False
    assert len(rep["approval_history"]) >= 3
    assert rep["feedback"][0]["submitted_by"] == "p4_analyst"
    assert db.query(ApprovalAuditLog).filter(ApprovalAuditLog.incident_id == inc_id).count() >= 3

    # 4. Sensor input validation (Suricata NDJSON + malformed line + Wazuh normalization)
    ndjson_content = (
        '{"timestamp":"2026-12-08T08:00:00+00:00","event_type":"alert","src_ip":"198.51.100.10",'
        '"dest_ip":"10.0.0.5","src_port":40001,"dest_port":22,"proto":"TCP","alert":{"signature":"SSH Scan"}}\n'
        '{MALFORMED_JSON_LINE\n'
    )
    suri_resp = client.post(
        "/api/events/upload",
        headers=analyst_headers,
        files={"file": ("phase4_test.json", ndjson_content.encode("utf-8"), "application/json")},
    )
    assert suri_resp.status_code == 201
    suri_body = suri_resp.json()
    assert suri_body["inserted"] == 1
    assert suri_body["malformed_json_count"] == 1
    assert db.query(NetworkEvent).filter(NetworkEvent.source_type == "suricata").count() >= 1

    # Wazuh normalization & malformed-record isolation via parse_wazuh_upload_text + /wazuh/upload
    wazuh_ndjson = (
        '{"id":"wz-p4-1","@timestamp":"2026-12-08T08:05:00Z",'
        '"agent":{"id":"001","name":"sensor-1"},'
        '"rule":{"id":"5710","level":10,"description":"SSH brute force attempt"},'
        '"data":{"srcip":"198.51.100.22","dstip":"10.0.0.5","srcport":"51200","dstport":"22"}}\n'
        '{"id":"wz-no-ts","rule":{"id":"1"}}\n'
        '{"id":"wz-bad-struct","rule":"not-a-dict"}\n'
        '{MALFORMED_WAZUH_LINE\n'
    )
    wz_parsed = parse_wazuh_upload_text(wazuh_ndjson)
    assert len(wz_parsed["events"]) == 2
    assert wz_parsed["events"][0]["source_ip"] == "198.51.100.22"
    assert wz_parsed["events"][0]["destination_port"] == 22
    assert wz_parsed["events"][0]["source_type"] == "wazuh"
    assert wz_parsed["events"][0]["event_timestamp"] == "2026-12-08T08:05:00Z"
    assert wz_parsed["malformed_json_count"] == 1
    assert wz_parsed["structurally_invalid_count"] == 1

    wz_upload = client.post(
        "/api/events/wazuh/upload",
        headers=analyst_headers,
        files={"file": ("phase4_wazuh.ndjson", wazuh_ndjson.encode("utf-8"), "application/json")},
    )
    assert wz_upload.status_code == 201
    wz_body = wz_upload.json()
    assert wz_body["inserted"] == 2
    assert wz_body["malformed_json_count"] == 1
    assert wz_body["structurally_invalid_count"] == 1
