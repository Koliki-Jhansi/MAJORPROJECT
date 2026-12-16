"""Phase 11: Human-in-the-Loop Incident Review and Decision Audit Validation."""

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
from database.models import User  # noqa: E402
from main import app  # noqa: E402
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


def _viewer_header(db, username: str) -> dict[str, str]:
    viewer = User(
        username=username,
        email=f"{username}@example.edu",
        hashed_password=hash_password("StrongPassword123"),
        role="viewer",
        is_active=True,
    )
    db.add(viewer)
    db.commit()
    db.refresh(viewer)
    tok = create_access_token(str(viewer.id), extra_claims={"role": "viewer"})
    return {"Authorization": f"Bearer {tok}"}


def test_phase11_complete_human_review_approve_and_audit_lifecycle(isolated_db):
    """Scenarios 1-6, 9-13: Lifecycle, analyst review, admin approve, duplicate/unauthorized guards, audit & simulation."""
    db = isolated_db
    client = TestClient(app)
    analyst_headers = _auth_header(client, "p11_analyst", "analyst")
    admin_headers = _auth_header(client, "p11_admin", "admin")
    viewer_headers = _viewer_header(db, "p11_viewer")

    ts = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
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
    wf_res = execute_and_persist_workflow(raw_event=suri_ev, db=db, source_type="suricata")
    inc_id = wf_res["incident_id"]

    # 1. New conflicting incident enters pending_approval lifecycle
    pending_list = client.get("/api/incidents?status=pending_approval", headers=admin_headers)
    assert pending_list.status_code == 200
    assert any(item["id"] == inc_id for item in pending_list.json()["items"])

    # 2. Analyst inspects full evidence (ML reliability, IDS rule evidence, conflict, coverage warning)
    detail_before = client.get(f"/api/incidents/{inc_id}", headers=analyst_headers)
    assert detail_before.status_code == 200
    body_before = detail_before.json()
    assert body_before["status"] == "pending_approval"
    assert body_before["evidence_assessment"]["ml_evidence"]["ml_confidence_reliable"] is False
    assert body_before["evidence_assessment"]["ids_evidence"]["alert"]["signature_id"] == 2001219
    assert body_before["evidence_assessment"]["evidence_conflict"]["ml_ids_conflict"] is True

    # 3. Analyst records review notes and assessment WITHOUT approving response
    rev_resp = client.post(
        f"/api/incidents/{inc_id}/review",
        headers=analyst_headers,
        json={"assessment": "needs_escalation", "notes": "Confirmed external SSH scan against bastion; escalate for admin."},
    )
    assert rev_resp.status_code == 201, rev_resp.text
    assert rev_resp.json()["incident_status"] == "pending_approval"
    assert rev_resp.json()["reviewer_username"] == "p11_analyst"
    assert rev_resp.json()["reviewer_role"] == "analyst"

    # Empty notes rejected
    assert (
        client.post(
            f"/api/incidents/{inc_id}/review",
            headers=analyst_headers,
            json={"assessment": "inconclusive", "notes": "   "},
        ).status_code
        == 422
    )

    # 4. Analyst cannot approve or reject
    assert client.post(f"/api/incidents/{inc_id}/approve", headers=analyst_headers).status_code == 403
    assert (
        client.post(
            f"/api/incidents/{inc_id}/reject",
            headers=analyst_headers,
            json={"reason": "Analyst should not be able to reject"},
        ).status_code
        == 403
    )

    # 10. Unauthorized users cannot access audit history or submit reviews
    assert client.get(f"/api/incidents/{inc_id}/approval-history").status_code == 401
    assert client.get(f"/api/incidents/{inc_id}/approval-history", headers=viewer_headers).status_code == 403
    assert (
        client.post(
            f"/api/incidents/{inc_id}/review",
            headers=viewer_headers,
            json={"assessment": "false_positive", "notes": "Viewer should be denied"},
        ).status_code
        == 403
    )

    # 6 & 13. Administrator approves pending action -> simulation mode only
    approve_resp = client.post(
        f"/api/incidents/{inc_id}/approve",
        headers=admin_headers,
        json={"reason": "Reviewed analyst escalation note; approved simulated escalation."},
    )
    assert approve_resp.status_code == 200, approve_resp.text
    app_data = approve_resp.json()
    assert app_data["incident_status"] == "simulated_response"
    assert app_data["is_actual_containment"] is False
    assert app_data["approved_by"] == "p11_admin"

    # 9. Duplicate approval and invalid IDs handled safely
    dup_approve = client.post(
        f"/api/incidents/{inc_id}/approve",
        headers=admin_headers,
        json={"reason": "Duplicate approve"},
    )
    assert dup_approve.status_code == 400
    assert client.post("/api/incidents/999999/approve", headers=admin_headers).status_code == 404

    # Resolve after approval
    resolve_resp = client.post(
        f"/api/incidents/{inc_id}/resolve",
        headers=analyst_headers,
        json={"reason": "SOC triage completed after simulated escalation."},
    )
    assert resolve_resp.status_code == 200
    assert resolve_resp.json()["incident_status"] == "resolved"

    # Cannot approve on resolved incident
    assert client.post(f"/api/incidents/{inc_id}/approve", headers=admin_headers).status_code == 400

    # 11 & 12. Audit history preserves every decision, identity, timestamp, and transition; evidence survives intact
    audit_resp = client.get(f"/api/incidents/{inc_id}/approval-history", headers=analyst_headers)
    assert audit_resp.status_code == 200
    items = audit_resp.json()["items"]
    decisions = [item["decision"] for item in items]
    assert "analyst_review:needs_escalation" in decisions
    assert "approved" in decisions
    assert "resolved" in decisions
    for entry in items:
        assert entry["actor_username"]
        assert entry["actor_role"]
        assert entry["created_at"]
        assert entry["simulation_mode"] is True

    detail_after = client.get(f"/api/incidents/{inc_id}", headers=admin_headers).json()
    assert len(detail_after["review_notes"]) == 1
    assert detail_after["review_notes"][0]["reviewer_username"] == "p11_analyst"
    assert detail_after["evidence_assessment"]["ids_evidence"]["alert"]["signature_id"] == 2001219
    assert detail_after["evidence_assessment"]["evidence_conflict"]["ml_ids_conflict"] is True


def test_phase11_rejection_requires_reason_and_handles_duplicates(isolated_db):
    """Scenarios 7, 8, 9, 11: Rejection requires non-empty reason, preserves audit history, blocks duplicate reject."""
    db = isolated_db
    client = TestClient(app)
    analyst_headers = _auth_header(client, "p11_rej_analyst", "analyst")
    admin_headers = _auth_header(client, "p11_rej_admin", "admin")

    ts = (datetime.now(timezone.utc) - timedelta(minutes=4)).strftime("%Y-%m-%dT%H:%M:%SZ")
    wz_ev = normalize_wazuh_alerts(
        [
            {
                "id": "1710000300.77777",
                "timestamp": ts,
                "rule": {"id": "5712", "description": "SSHD brute force", "level": 12},
                "agent": {"id": "011", "name": "auth-01"},
                "data": {"srcip": "93.184.216.34", "dstip": "10.0.0.15", "dstport": "22", "protocol": "tcp"},
            }
        ]
    )[0]
    wf_res = execute_and_persist_workflow(raw_event=wz_ev, db=db, source_type="wazuh")
    inc_id = wf_res["incident_id"]

    # 8. Missing or blank rejection reason is rejected (HTTP 422)
    assert client.post(f"/api/incidents/{inc_id}/reject", headers=admin_headers).status_code == 422
    assert (
        client.post(f"/api/incidents/{inc_id}/reject", headers=admin_headers, json={"reason": "   "}).status_code
        == 422
    )

    # 7. Valid rejection with reason succeeds
    rej_resp = client.post(
        f"/api/incidents/{inc_id}/reject",
        headers=admin_headers,
        json={"reason": "Authorized penetration test window confirmed by SOC lead."},
    )
    assert rej_resp.status_code == 200, rej_resp.text
    rej_data = rej_resp.json()
    assert rej_data["incident_status"] == "rejected"
    assert rej_data["rejected_by"] == "p11_rej_admin"
    assert rej_data["reason"] == "Authorized penetration test window confirmed by SOC lead."

    # 9. Duplicate rejection or approve-after-reject returns 400
    assert (
        client.post(
            f"/api/incidents/{inc_id}/reject",
            headers=admin_headers,
            json={"reason": "Duplicate reject"},
        ).status_code
        == 400
    )
    assert client.post(f"/api/incidents/{inc_id}/approve", headers=admin_headers).status_code == 400

    # 11. Audit log records rejection transition
    audit_items = client.get(f"/api/incidents/{inc_id}/approval-history", headers=analyst_headers).json()["items"]
    rej_entries = [item for item in audit_items if item["decision"] == "rejected"]
    assert len(rej_entries) == 1
    assert rej_entries[0]["previous_incident_status"] == "pending_approval"
    assert rej_entries[0]["new_incident_status"] == "rejected"
    assert rej_entries[0]["reason"] == "Authorized penetration test window confirmed by SOC lead."
