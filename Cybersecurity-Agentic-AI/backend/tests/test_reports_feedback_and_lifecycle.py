"""Tests for Phase 3: analyst feedback persistence, report synchronization/export, and incident resolve lifecycle."""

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
from database.models import Feedback, Incident, NetworkEvent, ResponseAction  # noqa: E402
from main import app  # noqa: E402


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
        yield db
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


def _seed_incident_with_pending_action(db) -> Incident:
    event = NetworkEvent(
        event_uid=f"phase3-ev-{datetime.now(timezone.utc).timestamp()}",
        source_type="api",
        source_ip="93.184.216.88",
        destination_ip="10.0.0.10",
        destination_port=443,
        protocol="TCP",
        event_timestamp=datetime.now(timezone.utc),
        raw_features={"Destination Port": 443},
        status="processed",
    )
    db.add(event)
    db.flush()

    inc = Incident(
        incident_uid=f"INC-P3-{event.id}",
        event_id=event.id,
        title="DDoS detected from 93.184.216.88",
        attack_category="DDoS",
        severity="High",
        status="pending_approval",
        summary="Initial summary.",
        report_json={"incident_uid": f"INC-P3-{event.id}"},
    )
    db.add(inc)
    db.flush()

    act = ResponseAction(
        incident_id=inc.id,
        action_type="simulate_block_ip",
        target_ip="93.184.216.88",
        policy_allowed=True,
        policy_reason="Permitted in simulation mode; approval required.",
        simulation_mode=True,
        requires_approval=True,
        approval_status="pending",
        execution_status="pending",
        details={"executed": False, "execution_status": "pending"},
    )
    db.add(act)
    db.commit()
    db.refresh(inc)
    return inc


def test_feedback_persistence_duplicate_guard_and_report_sync(test_db_session):
    """Verify feedback linkage, duplicate rejection, report synchronization, export, and resolve lifecycle."""
    db = test_db_session
    inc = _seed_incident_with_pending_action(db)
    client = TestClient(app)

    analyst_headers = _auth_header(client, "p3_analyst", "analyst")
    admin_headers = _auth_header(client, "p3_admin", "admin")

    # Cannot resolve while pending approval actions exist
    premature_resolve = client.post(f"/api/incidents/{inc.id}/resolve", headers=analyst_headers)
    assert premature_resolve.status_code == 400

    # Admin approves -> simulated_response
    approve_resp = client.post(
        f"/api/incidents/{inc.id}/approve",
        headers=admin_headers,
        json={"reason": "Approved simulated block for DDoS."},
    )
    assert approve_resp.status_code == 200
    assert approve_resp.json()["incident_status"] == "simulated_response"

    # Analyst submits feedback
    fb_resp = client.post(
        "/api/feedback",
        headers=analyst_headers,
        json={
            "incident_id": inc.id,
            "verdict": "true_positive",
            "corrected_label": "  DDoS ",
            "notes": " Confirmed traffic spike ",
        },
    )
    assert fb_resp.status_code == 201
    fb_data = fb_resp.json()
    assert fb_data["submitted_by"] == "p3_analyst"
    assert fb_data["submitted_by_role"] == "analyst"
    assert fb_data["corrected_label"] == "DDoS"
    assert fb_data["retraining_triggered"] is False
    assert db.query(Feedback).filter(Feedback.incident_id == inc.id).count() == 1

    # Exact duplicate submission by same analyst returns 409
    dup_fb = client.post(
        "/api/feedback",
        headers=analyst_headers,
        json={
            "incident_id": inc.id,
            "verdict": "true_positive",
            "corrected_label": "DDoS",
            "notes": "Confirmed traffic spike",
        },
    )
    assert dup_fb.status_code == 409

    # GET /api/feedback lists submitted feedback with incident_uid
    fb_list = client.get(f"/api/feedback?incident_id={inc.id}", headers=analyst_headers)
    assert fb_list.status_code == 200
    assert fb_list.json()["count"] == 1
    assert fb_list.json()["items"][0]["incident_uid"] == inc.incident_uid

    # Resolve incident after approval
    resolve_resp = client.post(
        f"/api/incidents/{inc.id}/resolve",
        headers=analyst_headers,
        json={"reason": "Reviewed and closed in simulation log."},
    )
    assert resolve_resp.status_code == 200
    assert resolve_resp.json()["incident_status"] == "resolved"
    assert resolve_resp.json()["resolved_by"] == "p3_analyst"

    # Double-resolve returns 400
    assert client.post(f"/api/incidents/{inc.id}/resolve", headers=analyst_headers).status_code == 400

    # Report detail reflects live lifecycle status, approval history, and feedback
    rep_detail = client.get(f"/api/reports/{inc.id}", headers=analyst_headers)
    assert rep_detail.status_code == 200
    rep_json = rep_detail.json()
    assert rep_json["status"] == "resolved"
    assert rep_json["is_actual_containment"] is False
    assert rep_json["report"]["lifecycle_status"] == "resolved"
    assert len(rep_json["approval_history"]) == 2
    assert rep_json["feedback"][0]["submitted_by"] == "p3_analyst"

    # Export JSON endpoint returns downloadable attachment
    exp_resp = client.get(f"/api/reports/{inc.id}/export", headers=analyst_headers)
    assert exp_resp.status_code == 200
    assert "attachment;" in exp_resp.headers["content-disposition"]
    assert exp_resp.json()["report"]["lifecycle_status"] == "resolved"

    # Missing report returns 404
    assert client.get("/api/reports/999999", headers=analyst_headers).status_code == 404
