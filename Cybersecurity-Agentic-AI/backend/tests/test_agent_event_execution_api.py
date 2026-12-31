"""Tests for event-specific Six-Agent LangGraph Pipeline listing and execution trace endpoints."""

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
    AgentExecutionLog,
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


def test_event_specific_six_agent_execution_benign_malicious_and_failed(isolated_db):
    """Verify /api/agents/events and /api/agents/events/{id}/execution for benign, malicious, and failed flows."""
    db = isolated_db
    client = TestClient(app)
    headers = _auth_header(client, "agent_trace_analyst")
    now = datetime.now(timezone.utc)

    evt_benign = NetworkEvent(
        event_uid="trace-benign-1",
        source_type="csv",
        source_ip="10.0.0.10",
        destination_ip="10.0.0.20",
        protocol="TCP",
        event_timestamp=now,
        raw_features={},
        status="processed",
    )
    evt_mal = NetworkEvent(
        event_uid="trace-mal-1",
        source_type="csv",
        source_ip="0.0.0.0",
        destination_ip="0.0.0.0",
        source_port=None,
        destination_port=8080,
        protocol="TCP",
        event_timestamp=now,
        raw_features={},
        status="processed",
    )
    evt_fail = NetworkEvent(
        event_uid="trace-fail-1",
        source_type="csv",
        source_ip="203.0.113.60",
        destination_ip="10.0.0.40",
        protocol="TCP",
        event_timestamp=now,
        raw_features={},
        status="failed",
    )
    evt_ingested = NetworkEvent(
        event_uid="trace-ingested-1",
        source_type="csv",
        source_ip="10.0.0.99",
        destination_ip="10.0.0.100",
        protocol="TCP",
        event_timestamp=now,
        raw_features={},
        status="ingested",
    )
    db.add_all([evt_benign, evt_mal, evt_fail, evt_ingested])
    db.flush()

    det_ben = DetectionResult(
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
    det_mal = DetectionResult(
        event_id=evt_mal.id,
        model_name="cicids2017_xgb_200k_clean",
        model_version="1.0.0",
        is_malicious=True,
        predicted_label="DDoS",
        attack_category="DDoS",
        confidence=0.96,
        class_probabilities={"DDoS": 0.96},
        inference_time_ms=1.5,
    )
    det_fail = DetectionResult(
        event_id=evt_fail.id,
        model_name="cicids2017_xgb_200k_clean",
        model_version="1.0.0",
        is_malicious=True,
        predicted_label="DDoS",
        attack_category="DDoS",
        confidence=0.90,
        class_probabilities={"DDoS": 0.90},
        inference_time_ms=1.4,
    )
    db.add_all([det_ben, det_mal, det_fail])
    db.flush()

    inv_mal = Investigation(
        event_id=evt_mal.id,
        detection_id=det_mal.id,
        source_ip="0.0.0.0",
        destination_ip="0.0.0.0",
        repeated_pattern_count=42,
        evidence={},
        unavailable_data=["Packet payload"],
        summary="Compiled 42 correlated historical records without packet payload.",
    )
    risk_mal = RiskAssessment(
        detection_id=det_mal.id,
        risk_score=85.0,
        risk_level="Critical",
        score_breakdown={
            "components": [
                {"name": "ml_confidence", "points": 43.2, "max_points": 45.0, "basis": "ML confidence 96.0% * 45"},
                {"name": "attack_category_severity", "points": 35.0, "max_points": 35.0, "basis": "Category weight for 'DDoS'"},
            ]
        },
        explanation="Critical DDoS risk from confidence and category severity.",
    )
    inc_mal = Incident(
        incident_uid="INC-TRACE-1",
        event_id=evt_mal.id,
        title="DDoS",
        attack_category="DDoS",
        severity="Critical",
        status="simulated",
        summary="Complete untruncated incident report summary for INC-TRACE-1 covering detection, investigation, risk, and simulation.",
        report_json={},
    )
    db.add_all([inv_mal, risk_mal, inc_mal])
    db.flush()
    act_mal = ResponseAction(
        incident_id=inc_mal.id,
        action_type="notify_admin",
        target_ip="0.0.0.0",
        policy_allowed=True,
        policy_reason="Notification only.",
        simulation_mode=True,
        requires_approval=False,
        approval_status="auto_approved",
        execution_status="simulated",
        details={},
    )
    db.add(act_mal)

    # Benign short-circuit: 2 logs only
    db.add_all([
        AgentExecutionLog(
            workflow_run_id="run-ben-1",
            event_id=evt_benign.id,
            agent_name="MonitoringAgent",
            status="completed",
            duration_ms=1.0,
            input_summary={"source_type": "csv"},
            output_summary={"source_ip": "10.0.0.10", "destination_ip": "10.0.0.20"},
        ),
        AgentExecutionLog(
            workflow_run_id="run-ben-1",
            event_id=evt_benign.id,
            agent_name="DetectionAgent",
            status="completed",
            duration_ms=2.0,
            input_summary={},
            output_summary={"predicted_label": "BENIGN", "is_malicious": False, "confidence": 0.99},
        ),
    ])

    # Malicious escalation: all 6 logs
    for ag_name, out in [
        ("MonitoringAgent", {"source_ip": "0.0.0.0", "destination_ip": "0.0.0.0"}),
        ("DetectionAgent", {"predicted_label": "DDoS", "is_malicious": True, "confidence": 0.96}),
        ("InvestigationAgent", {"repeated_pattern_count": 42}),
        ("RiskAgent", {"risk_score": 85.0, "risk_level": "Critical"}),
        ("ResponseAgent", {"action_type": "notify_admin", "approval_status": "auto_approved", "execution_status": "simulated"}),
        ("ReportingAgent", {"incident_uid": "INC-TRACE-1"}),
    ]:
        db.add(
            AgentExecutionLog(
                workflow_run_id="run-mal-1",
                event_id=evt_mal.id,
                agent_name=ag_name,
                status="completed",
                duration_ms=1.5,
                input_summary={"attack_category": "DDoS", "source_ip": "203.0.113.50"},
                output_summary=out,
            )
        )

    # Failed workflow: 1-3 completed, 4 failed, 5-6 absent
    for ag_name, st in [
        ("MonitoringAgent", "completed"),
        ("DetectionAgent", "completed"),
        ("InvestigationAgent", "completed"),
        ("RiskAgent", "failed"),
    ]:
        db.add(
            AgentExecutionLog(
                workflow_run_id="run-fail-1",
                event_id=evt_fail.id,
                agent_name=ag_name,
                status=st,
                duration_ms=1.0,
                input_summary={},
                output_summary={},
            )
        )
    db.commit()

    # 1. Processed events list excludes unevaluated ingested event
    list_resp = client.get("/api/agents/events", headers=headers)
    assert list_resp.status_code == 200, list_resp.text
    list_data = list_resp.json()
    assert list_data["total"] == 3
    listed_ids = {item["event_id"] for item in list_data["items"]}
    assert evt_ingested.id not in listed_ids
    assert listed_ids == {evt_benign.id, evt_mal.id, evt_fail.id}
    ben_item = next(item for item in list_data["items"] if item["event_id"] == evt_benign.id)
    assert ben_item["severity"] == "None"

    # 2. Benign short-circuit trace: 2 of 6 executed, 4 skipped
    ben_resp = client.get(f"/api/agents/events/{evt_benign.id}/execution", headers=headers)
    assert ben_resp.status_code == 200, ben_resp.text
    ben_trace = ben_resp.json()
    assert ben_trace["executed_count"] == 2
    assert ben_trace["skipped_count"] == 4
    assert ben_trace["failed_count"] == 0
    assert [a["execution_status"] for a in ben_trace["agents"]] == [
        "Executed",
        "Executed",
        "Skipped",
        "Skipped",
        "Skipped",
        "Skipped",
    ]
    assert "normal traffic" in ben_trace["agents"][2]["result"].lower()

    # 3. Malicious escalation trace: 6 of 6 executed in exact order with accurate DB-backed details
    mal_resp = client.get(f"/api/agents/events/{evt_mal.id}/execution", headers=headers)
    assert mal_resp.status_code == 200, mal_resp.text
    mal_trace = mal_resp.json()
    assert mal_trace["executed_count"] == 6
    assert [a["agent_name"] for a in mal_trace["agents"]] == [
        "Network Monitoring Agent",
        "Threat Detection Agent",
        "Threat Investigation Agent",
        "Risk Assessment Agent",
        "Incident Response Agent",
        "Reporting and Learning Agent",
    ]
    assert all(a["execution_status"] == "Executed" for a in mal_trace["agents"])
    # 3a. Monitoring: missing IPs & source port explicitly say "Not available in uploaded data"
    assert "Not available in uploaded data" in mal_trace["agents"][0]["finding"]
    assert "0.0.0.0" not in mal_trace["agents"][0]["finding"]
    # 3b. Detection: exact confidence & automated prediction caveat
    assert "96.00%" in mal_trace["agents"][1]["finding"]
    assert "not an independently verified attack" in mal_trace["agents"][1]["finding"]
    # 3c. Investigation: placeholder source IP must report unavailable correlation (not attribute 42 events)
    assert "Source-based historical correlation: Unavailable" in mal_trace["agents"][2]["finding"]
    assert "No historical events attributed" in mal_trace["agents"][2]["finding"]
    # 3d. Risk: actual score, severity, and contributing factors
    assert "85.00/100" in mal_trace["agents"][3]["finding"]
    assert "ml confidence: 43.2/45.0" in mal_trace["agents"][3]["finding"]
    # 3e. Response: auto_approved clarification & simulation disclaimer
    assert "auto_approved" in mal_trace["agents"][4]["finding"]
    assert "does not represent an actual security containment action" in mal_trace["agents"][4]["result"]
    assert "no live firewall rules or system changes were performed" in mal_trace["agents"][4]["result"]
    # 3f. Reporting: complete untruncated report summary, Report ID, and actual status
    assert "INC-TRACE-1" in mal_trace["agents"][5]["finding"]
    assert "simulated" in mal_trace["agents"][5]["finding"]
    assert "Complete untruncated incident report summary for INC-TRACE-1" in mal_trace["agents"][5]["result"]

    # 4. Failed trace: 3 Executed, 1 Failed, 2 Skipped
    fail_resp = client.get(f"/api/agents/events/{evt_fail.id}/execution", headers=headers)
    assert fail_resp.status_code == 200, fail_resp.text
    fail_trace = fail_resp.json()
    assert fail_trace["executed_count"] == 3
    assert fail_trace["failed_count"] == 1
    assert fail_trace["skipped_count"] == 2
    assert [a["execution_status"] for a in fail_trace["agents"]] == [
        "Executed",
        "Executed",
        "Executed",
        "Failed",
        "Skipped",
        "Skipped",
    ]
