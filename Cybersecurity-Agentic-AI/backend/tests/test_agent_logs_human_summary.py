"""Tests for human-understandable Agent Execution Logs summaries."""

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
from database.models import AgentExecutionLog, Incident, NetworkEvent  # noqa: E402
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
        json={"username": username, "email": f"{username}@example.edu", "password": "StrongPassword123", "role": "analyst"},
    )
    assert reg.status_code == 201, reg.text
    resp = client.post("/api/auth/login", json={"username_or_email": username, "password": "StrongPassword123"})
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def test_agent_logs_return_plain_english_human_summary_and_preserve_records(isolated_db):
    """Verify all 6 agents, failed logs, missing info fallback, and related incident UID."""
    db = isolated_db
    client = TestClient(app)
    headers = _auth_header(client, "logs_analyst")

    ev = NetworkEvent(
        event_uid="ev-logs-1",
        source_type="csv",
        source_ip="93.184.216.34",
        destination_ip="10.0.0.15",
        destination_port=80,
        protocol="TCP",
        event_timestamp=datetime.now(timezone.utc),
        raw_features={"Destination Port": 80},
        status="processed",
    )
    db.add(ev)
    db.flush()

    inc = Incident(
        incident_uid="INC-LOGS01",
        event_id=ev.id,
        title="DDoS detected from 93.184.216.34",
        attack_category="DDoS",
        severity="Critical",
        status="open",
        summary="DDoS summary",
        report_json={},
    )
    db.add(inc)
    db.flush()

    entries = [
        ("MonitoringAgent", "completed", {"source_type": "csv"}, {"source_ip": "93.184.216.34", "destination_ip": "10.0.0.15"}, None),
        ("DetectionAgent", "completed", {"event_uid": "ev-logs-1"}, {"predicted_label": "DDoS", "is_malicious": True, "confidence": 0.95}, None),
        ("InvestigationAgent", "completed", {"source_ip": "93.184.216.34", "attack_category": "DDoS"}, {"repeated_pattern_count": 3}, None),
        ("RiskAgent", "completed", {"attack_category": "DDoS"}, {"risk_score": 85.0, "risk_level": "Critical"}, None),
        ("ResponseAgent", "completed", {"risk_level": "Critical"}, {"action_type": "notify_admin", "approval_status": "pending"}, None),
        ("ReportingAgent", "completed", {"incident_uid": "INC-LOGS01"}, {"summary_length": 120}, None),
        ("DetectionAgent", "failed", {"event_uid": "ev-logs-2"}, {}, "ValueError: Traceback internal debug info"),
        ("InvestigationAgent", "completed", {}, {}, None),
    ]
    for agent_name, st, inp, out, err in entries:
        db.add(
            AgentExecutionLog(
                workflow_run_id="run-logs-1",
                event_id=ev.id if agent_name != "DetectionAgent" or st != "failed" else None,
                agent_name=agent_name,
                status=st,
                duration_ms=2.5,
                input_summary=inp,
                output_summary=out,
                error_message=err,
            )
        )
    db.commit()

    resp = client.get("/api/agents/logs?limit=20", headers=headers)
    assert resp.status_code == 200, resp.text
    items = resp.json()["items"]
    assert len(items) == len(entries)

    det_ok = next(i for i in items if i["agent_name"] == "DetectionAgent" and i["status"] == "completed")
    hs_det = det_ok["human_summary"]
    assert hs_det["display_name"] == "Detection Agent"
    assert hs_det["execution_status"] == "Completed"
    assert hs_det["incident_uid"] == "INC-LOGS01"
    assert "95.0%" in hs_det["finding"]
    assert "not yet verified" in hs_det["finding"].lower()

    det_fail = next(i for i in items if i["agent_name"] == "DetectionAgent" and i["status"] == "failed")
    assert det_fail["human_summary"]["execution_status"] == "Failed"
    assert "Traceback" not in det_fail["human_summary"]["result"]
    assert "ValueError" not in det_fail["human_summary"]["finding"]

    inv_empty = next(i for i in items if i["agent_name"] == "InvestigationAgent" and i["output_summary"] == {})
    assert inv_empty["human_summary"]["finding"] == "Information not available."
