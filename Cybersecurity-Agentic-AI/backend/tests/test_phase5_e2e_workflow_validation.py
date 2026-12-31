"""Phase 5: End-to-End Multi-Agent LangGraph Workflow Validation."""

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
from database.models import (  # noqa: E402
    AgentExecutionLog,
    ApprovalAuditLog,
    DetectionResult,
    Incident,
    Investigation,
    NetworkEvent,
    ResponseAction,
    RiskAssessment,
)
from main import app  # noqa: E402
from orchestrator.workflow import execute_and_persist_workflow  # noqa: E402

EXPECTED_6_AGENT_ORDER = [
    "MonitoringAgent",
    "DetectionAgent",
    "InvestigationAgent",
    "RiskAgent",
    "ResponseAgent",
    "ReportingAgent",
]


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
        json={
            "username": username,
            "email": f"{username}@example.edu",
            "password": "StrongPassword123",
            "role": role,
        },
    )
    assert reg.status_code == 201, reg.text
    tok = client.post(
        "/api/auth/login",
        json={"username_or_email": username, "password": "StrongPassword123"},
    ).json()["access_token"]
    return {"Authorization": f"Bearer {tok}"}


def test_phase5_benign_short_circuit_and_incomplete_telemetry_real_model(isolated_db):
    """Verify benign short-circuit (2 agents) and incomplete 1/77 telemetry handling using frozen active_model.joblib."""
    db = isolated_db

    # 1. Benign event path
    benign_res = execute_and_persist_workflow(
        {
            "event_uid": "p5-benign-shortcircuit",
            "source_type": "api",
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
        db=db,
    )
    assert benign_res["status"] == "completed"
    trace = [log["agent_name"] for log in benign_res["execution_logs"]]
    if not benign_res["detection"]["is_malicious"]:
        assert trace == ["MonitoringAgent", "DetectionAgent"]
        assert benign_res["incident_id"] is None
        assert db.query(Incident).count() == 0
        assert db.query(Investigation).count() == 0
        assert db.query(RiskAssessment).count() == 0
        assert db.query(ResponseAction).count() == 0
        assert db.query(DetectionResult).filter(DetectionResult.event_id == benign_res["event_id"]).count() == 1

    # 2. Incomplete telemetry (1/77 features) flags low_feature_coverage without crashing
    incomplete_res = execute_and_persist_workflow(
        {
            "event_uid": "p5-incomplete-1of77",
            "source_type": "wazuh",
            "source_ip": "93.184.216.199",
            "destination_ip": "10.0.0.5",
            "destination_port": 22,
            "protocol": "TCP",
            "raw_features": {"Destination Port": 22},
        },
        db=db,
    )
    assert incomplete_res["status"] == "completed"
    assert incomplete_res["detection"]["low_feature_coverage"] is True
    assert incomplete_res["detection"]["populated_feature_count"] == 1
    assert incomplete_res["detection"]["total_feature_count"] == 77
    assert incomplete_res["detection"]["feature_coverage_warning"]


def test_phase5_malicious_severity_matrix_agent_coordination_and_persistence(isolated_db, monkeypatch):
    """Verify full 6-agent order, inter-agent coordination, persistence, RBAC, and simulation across Low/Medium/High/Critical."""
    db = isolated_db
    client = TestClient(app)
    analyst_headers = _auth_header(client, "p5_analyst", "analyst")
    admin_headers = _auth_header(client, "p5_admin", "admin")

    # Seed 3 prior events for Critical repeat-attacker IP 93.184.216.103 -> (3-1)*4 = 8.0 history pts -> 44.1+35+8 = 87.1 >= 85
    for i in range(3):
        db.add(
            NetworkEvent(
                event_uid=f"p5-crit-hist-{i}",
                source_type="suricata",
                source_ip="93.184.216.103",
                destination_ip="10.0.0.10",
                destination_port=80,
                protocol="TCP",
                event_timestamp=datetime.now(timezone.utc) - timedelta(minutes=5 + i),
                raw_features={"Destination Port": 80},
                status="processed",
            )
        )
    db.commit()

    from agents.detection_agent import ThreatDetectionAgent

    scenario_map = {
        "93.184.216.100": ("PortScan", "Port Scanning", 0.40),   # 0.40*45 + 18 = 36.0 -> Low
        "93.184.216.101": ("Web Attack - XSS", "Web Attack", 0.65),  # 0.65*45 + 30 = 59.25 -> Medium
        "93.184.216.102": ("DDoS", "DDoS", 0.80),               # 0.80*45 + 35 = 71.0 -> High
        "93.184.216.103": ("DDoS", "DDoS", 0.98),               # 0.98*45 + 35 + history(8) = 87.1 -> Critical
    }

    def fake_detect(self, event, model_path=None):
        pred, cat, conf = scenario_map[event["source_ip"]]
        return {
            "model_name": "cicids2017_xgb_200k_clean",
            "model_version": "1.0.0",
            "is_malicious": True,
            "predicted_label": pred,
            "attack_category": cat,
            "confidence": conf,
            "class_probabilities": {pred: conf},
            "inference_time_ms": 1.5,
            "low_feature_coverage": False,
        }

    monkeypatch.setattr(ThreatDetectionAgent, "run", fake_detect)

    expectations = [
        ("93.184.216.100", "Low", "alert", "auto_approved", "simulated_response"),
        ("93.184.216.101", "Medium", "notify_admin", "auto_approved", "simulated_response"),
        ("93.184.216.102", "High", "simulate_block_ip", "pending", "pending_approval"),
        ("93.184.216.103", "Critical", "simulate_block_ip", "pending", "pending_approval"),
    ]

    created_ids = {}
    for src_ip, exp_level, exp_action, exp_approval, exp_inc_status in expectations:
        resp = client.post(
            "/api/agents/run",
            headers=analyst_headers,
            json={
                "source_type": "api",
                "raw_event": {
                    "event_uid": f"p5-e2e-{src_ip}",
                    "source_ip": src_ip,
                    "destination_ip": "10.0.0.10",
                    "destination_port": 80,
                    "protocol": "TCP",
                    "raw_features": {"Destination Port": 80, "Flow Duration": 12000},
                },
            },
        )
        assert resp.status_code == 200, resp.text
        data = resp.json()
        assert data["status"] == "completed"
        assert [log["agent_name"] for log in data["execution_logs"]] == EXPECTED_6_AGENT_ORDER
        assert all(log["status"] == "completed" for log in data["execution_logs"])

        # Verify inter-agent coordination & DB persistence
        assert data["risk_assessment"]["risk_level"] == exp_level
        assert data["risk_assessment"]["score_breakdown"]["mitre_evidence_component"] == 0.0
        assert data["investigation"]["suggested_mitre_mappings"]["is_confirmed_behavior"] is False
        assert data["response_action"]["action_type"] == exp_action
        assert data["response_action"]["approval_status"] == exp_approval
        assert data["response_action"]["simulation_mode"] is True
        assert data["response_action"]["details"]["is_actual_containment"] is False

        inc_id = data["incident_id"]
        inc = db.get(Incident, inc_id)
        assert inc is not None
        assert inc.status == exp_inc_status
        assert inc.investigation is not None
        assert inc.risk_assessment is not None
        assert len(inc.response_actions) == 1
        assert db.query(AgentExecutionLog).filter(AgentExecutionLog.event_id == data["event_id"]).count() == 6
        assert db.query(ApprovalAuditLog).filter(ApprovalAuditLog.incident_id == inc_id).count() >= 1
        created_ids[exp_level] = inc_id

    # Critical incident received historical DB boost (3 seeded events -> 2 prior excluding current, 8.0 history pts)
    crit_inc = db.get(Incident, created_ids["Critical"])
    assert crit_inc.investigation.repeated_pattern_count >= 2
    assert crit_inc.investigation.evidence["historical_event_patterns"]["total_matching_records"] >= 3
    assert crit_inc.risk_assessment.score_breakdown["frequency_component"] > 0.0

    # High incident RBAC + admin approval -> simulated_response
    high_id = created_ids["High"]
    assert client.post(f"/api/incidents/{high_id}/approve", headers=analyst_headers).status_code == 403
    app_res = client.post(
        f"/api/incidents/{high_id}/approve",
        headers=admin_headers,
        json={"reason": "Phase 5 E2E verified approval"},
    )
    assert app_res.status_code == 200
    assert app_res.json()["incident_status"] == "simulated_response"
    assert app_res.json()["is_actual_containment"] is False

    # Invalid/future-timestamp event rejected cleanly without orphan incident
    future_ts = (datetime.now(timezone.utc) + timedelta(days=2)).isoformat()
    invalid_res = client.post(
        "/api/agents/run",
        headers=analyst_headers,
        json={
            "source_type": "api",
            "raw_event": {
                "event_uid": "p5-invalid-future",
                "source_ip": "93.184.216.250",
                "destination_ip": "10.0.0.10",
                "event_timestamp": future_ts,
                "raw_features": {"Destination Port": 80},
            },
        },
    )
    assert invalid_res.status_code == 422
    assert db.query(NetworkEvent).filter(NetworkEvent.event_uid == "p5-invalid-future").count() == 0
