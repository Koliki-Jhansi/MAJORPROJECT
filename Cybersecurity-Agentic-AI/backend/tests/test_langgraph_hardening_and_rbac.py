"""Tests for LangGraph downstream error handling, agent logging, and incident admin RBAC."""

import sys
from pathlib import Path

from fastapi.testclient import TestClient
import pandas as pd
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from config import get_settings  # noqa: E402
from database.connection import Base, get_db  # noqa: E402
from database.models import AgentExecutionLog, Incident  # noqa: E402
from main import app  # noqa: E402
from ml.predict import _MODEL_CACHE  # noqa: E402
from ml.train_model import train_intrusion_model  # noqa: E402


@pytest.fixture()
def hardened_env(tmp_path: Path, monkeypatch):
    """Isolated SQLite DB and temporary trained model for workflow hardening & RBAC tests."""
    dataset_dir = tmp_path / "dataset"
    models_dir = tmp_path / "trained_models"
    dataset_dir.mkdir(parents=True, exist_ok=True)
    models_dir.mkdir(parents=True, exist_ok=True)

    rows = []
    for i in range(25):
        rows.append({"Destination Port": 443, "Flow Duration": 1500.0 + i, "Total Fwd Packets": 6.0, "Label": "BENIGN"})
        rows.append({"Destination Port": 80, "Flow Duration": 92000.0 + i, "Total Fwd Packets": 200.0, "Label": "DDoS"})
    csv_path = dataset_dir / "sample.csv"
    pd.DataFrame(rows).to_csv(csv_path, index=False)

    settings = get_settings()
    monkeypatch.setattr(settings, "dataset_dir", str(dataset_dir))
    monkeypatch.setattr(settings, "trained_models_dir", str(models_dir))
    _MODEL_CACHE["path"] = None
    _MODEL_CACHE["mtime"] = None
    _MODEL_CACHE["bundle"] = None

    train_intrusion_model(csv_path, algorithm="random_forest", output_dir=models_dir, run_cv=False)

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
    client = TestClient(app)

    client.post(
        "/api/auth/register",
        json={
            "username": "soc_admin_user",
            "email": "admin_rbac@example.edu",
            "password": "StrongPassword123",
            "role": "admin",
        },
    )
    client.post(
        "/api/auth/register",
        json={
            "username": "soc_analyst_user",
            "email": "analyst_rbac@example.edu",
            "password": "StrongPassword123",
            "role": "analyst",
        },
    )

    admin_tok = client.post(
        "/api/auth/login",
        json={"username_or_email": "soc_admin_user", "password": "StrongPassword123"},
    ).json()["access_token"]
    analyst_tok = client.post(
        "/api/auth/login",
        json={"username_or_email": "soc_analyst_user", "password": "StrongPassword123"},
    ).json()["access_token"]

    try:
        yield {
            "client": client,
            "admin_headers": {"Authorization": f"Bearer {admin_tok}"},
            "analyst_headers": {"Authorization": f"Bearer {analyst_tok}"},
            "session_factory": TestingSessionLocal,
        }
    finally:
        app.dependency_overrides.clear()
        Base.metadata.drop_all(bind=test_engine)
        test_engine.dispose()


def _ddos_payload(uid_suffix: str) -> dict:
    return {
        "raw_event": {
            "event_uid": f"evt-ddos-{uid_suffix}",
            "source_ip": "93.184.216.88",
            "destination_ip": "10.0.0.10",
            "source_port": 44444,
            "destination_port": 80,
            "protocol": "TCP",
            "raw_features": {
                "Destination Port": 80,
                "Flow Duration": 92010.0,
                "Total Fwd Packets": 200.0,
            },
        }
    }


@pytest.mark.parametrize(
    "patch_target,expected_failed_agent,expected_log_count",
    [
        ("agents.investigation_agent.ThreatInvestigationAgent.run", "InvestigationAgent", 3),
        ("agents.risk_agent.RiskAssessmentAgent.run", "RiskAgent", 4),
        ("agents.response_agent.IncidentResponseAgent.run", "ResponseAgent", 5),
        ("agents.reporting_agent.ReportingLearningAgent.run", "ReportingAgent", 6),
    ],
)
def test_downstream_node_failure_captured_and_logged_without_crash(
    hardened_env, monkeypatch, patch_target, expected_failed_agent, expected_log_count
):
    """Failure in any downstream node must not crash API and must log failed status in DB."""
    client: TestClient = hardened_env["client"]
    headers = hardened_env["admin_headers"]
    SessionLocal = hardened_env["session_factory"]

    def raise_boom(*args, **kwargs):
        raise RuntimeError(f"Simulated failure in {expected_failed_agent}")

    monkeypatch.setattr(patch_target, raise_boom)

    resp = client.post("/api/agents/run", headers=headers, json=_ddos_payload(expected_failed_agent))
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "failed"
    assert body["failed_agent"] == expected_failed_agent
    assert f"Simulated failure in {expected_failed_agent}" in body["error"]
    assert body["incident_id"] is None
    assert len(body["execution_logs"]) == expected_log_count
    assert body["execution_logs"][-1]["status"] == "failed"
    assert body["execution_logs"][-1]["agent_name"] == expected_failed_agent

    db = SessionLocal()
    try:
        failed_logs = (
            db.query(AgentExecutionLog)
            .filter(AgentExecutionLog.workflow_run_id == body["workflow_run_id"])
            .filter(AgentExecutionLog.status == "failed")
            .all()
        )
        assert len(failed_logs) == 1
        assert failed_logs[0].agent_name == expected_failed_agent
        assert db.query(Incident).count() == 0
    finally:
        db.close()


def test_incident_approve_and_reject_require_admin_role(hardened_env):
    """Non-admin users must receive 403 on approve/reject; admin users succeed."""
    client: TestClient = hardened_env["client"]
    admin_headers = hardened_env["admin_headers"]
    analyst_headers = hardened_env["analyst_headers"]

    # Run malicious workflow -> creates pending_approval incident
    run_resp = client.post("/api/agents/run", headers=analyst_headers, json=_ddos_payload("rbac-1"))
    assert run_resp.status_code == 200
    incident_id = run_resp.json()["incident_id"]
    assert incident_id is not None

    # Unauthenticated -> 401
    assert client.post(f"/api/incidents/{incident_id}/approve").status_code == 401
    assert client.post(f"/api/incidents/{incident_id}/reject").status_code == 401

    # Non-admin analyst -> 403
    analyst_approve = client.post(f"/api/incidents/{incident_id}/approve", headers=analyst_headers)
    assert analyst_approve.status_code == 403
    analyst_reject = client.post(f"/api/incidents/{incident_id}/reject", headers=analyst_headers)
    assert analyst_reject.status_code == 403

    # Admin -> 200 (simulated response only, never marked contained)
    admin_approve = client.post(f"/api/incidents/{incident_id}/approve", headers=admin_headers)
    assert admin_approve.status_code == 200
    assert admin_approve.json()["incident_status"] == "simulated_response"
    assert admin_approve.json()["is_actual_containment"] is False

    # Duplicate event_uid is skipped cleanly
    dup_resp = client.post("/api/agents/run", headers=admin_headers, json=_ddos_payload("rbac-1"))
    assert dup_resp.status_code == 200
    assert dup_resp.json()["is_duplicate"] is True
    assert dup_resp.json()["status"] == "duplicate"
