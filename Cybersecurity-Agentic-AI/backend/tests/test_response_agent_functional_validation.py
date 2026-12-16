"""Phase 4: Functional validation scenarios for AI Response Agent, IP guardrails, RBAC, lifecycle, and legacy compatibility."""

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

from agents.response_agent import IncidentResponseAgent  # noqa: E402
from database.connection import Base, get_db  # noqa: E402
from database.models import ApprovalAuditLog, Incident, NetworkEvent, ResponseAction  # noqa: E402
from main import app  # noqa: E402
from orchestrator.workflow import execute_and_persist_workflow  # noqa: E402
from security.policies import evaluate_response_policy  # noqa: E402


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


@pytest.mark.parametrize(
    "severity,risk_score,category,target_ip,expected_action,expected_approval",
    [
        ("Low", 28.0, "Web Attack", "93.184.216.10", "alert", "auto_approved"),
        ("Medium", 52.0, "Brute Force", "93.184.216.11", "notify_admin", "auto_approved"),
        ("High", 78.0, "DDoS", "93.184.216.12", "simulate_block_ip", "pending"),
        ("Critical", 92.0, "DDoS", "93.184.216.13", "simulate_block_ip", "pending"),
        ("High", 78.0, "DDoS", "10.0.0.25", "notify_admin", "auto_approved"),
        ("Critical", 91.0, "Brute Force", "203.0.113.55", "notify_admin", "auto_approved"),
        ("High", 76.0, "Web Attack", "198.51.100.10", "notify_admin", "auto_approved"),
        ("High", 75.0, "DDoS", "invalid-ip-target", "notify_admin", "auto_approved"),
    ],
)
def test_phase4_functional_scenarios_matrix(
    severity, risk_score, category, target_ip, expected_action, expected_approval
):
    """Verify ResponseAgent recommendations, rationale, outcome, impact, and simulation-only flags across severities, categories, and IPs."""
    agent = IncidentResponseAgent()
    res = agent.run(
        event={"source_ip": target_ip, "destination_ip": "10.0.0.10"},
        risk={"risk_level": severity, "risk_score": risk_score},
        incident_uid=f"INC-FUNC-{severity}-{target_ip}",
        detection={"attack_category": category, "confidence": 0.90, "low_feature_coverage": False},
        investigation={"historical_event_patterns": {"historical_events_from_source_ip": 2, "prior_malicious_detections_for_source_ip": 1}},
        approved=False,
    )
    assert res["action_type"] == expected_action
    assert res["approval_status"] == expected_approval
    assert res["policy_allowed"] is True
    assert res["simulation_mode"] is True
    assert res["details"]["is_actual_containment"] is False
    assert res["details"]["host_firewall_modified"] is False
    assert res["details"]["verification"]["os_firewall_untouched"] is True
    assert res["recommendation_rationale"]
    assert res["expected_outcome"]
    assert res["potential_impact"]

    if expected_action == "notify_admin" and severity in ("High", "Critical"):
        block_check = evaluate_response_policy("simulate_block_ip", severity, target_ip)
        assert block_check.policy_allowed is False


def test_phase4_approval_rejection_persistence_rbac_and_legacy_compatibility(isolated_db, monkeypatch):
    """Verify full E2E workflow, analyst 403, admin approve/reject, metadata persistence after approval, and legacy compatibility."""
    db = isolated_db
    client = TestClient(app)
    analyst_headers = _auth_header(client, "func_analyst", "analyst")
    admin_headers = _auth_header(client, "func_admin", "admin")

    from agents.detection_agent import ThreatDetectionAgent

    def fake_detect(self, event, model_path=None):
        is_crit = event.get("source_ip") == "93.184.216.13"
        return {
            "model_name": "cicids2017_xgb_200k_clean",
            "model_version": "1.0.0",
            "is_malicious": True,
            "predicted_label": "DDoS",
            "attack_category": "DDoS",
            "confidence": 0.99 if is_crit else 0.80,
            "class_probabilities": {"DDoS": 0.99 if is_crit else 0.80},
            "inference_time_ms": 1.0,
            "low_feature_coverage": False,
        }

    monkeypatch.setattr(ThreatDetectionAgent, "run", fake_detect)

    # High-risk incident -> admin approval path
    wf_high = execute_and_persist_workflow(
        {
            "event_uid": "func-high-ddos",
            "source_type": "api",
            "source_ip": "93.184.216.12",
            "destination_ip": "10.0.0.10",
            "destination_port": 80,
            "protocol": "TCP",
            "raw_features": {"Destination Port": 80},
        },
        db=db,
    )
    inc_high_id = wf_high["incident_id"]
    assert inc_high_id is not None

    # Analyst cannot approve or reject
    assert client.post(f"/api/incidents/{inc_high_id}/approve", headers=analyst_headers).status_code == 403
    assert client.post(f"/api/incidents/{inc_high_id}/reject", headers=analyst_headers).status_code == 403

    # Admin approves -> simulated_response + metadata preserved
    app_resp = client.post(
        f"/api/incidents/{inc_high_id}/approve",
        headers=admin_headers,
        json={"reason": "Functional validation approval"},
    )
    assert app_resp.status_code == 200
    app_body = app_resp.json()
    assert app_body["incident_status"] == "simulated_response"
    assert app_body["is_actual_containment"] is False
    assert app_body["actions"][0]["details"]["verification"]["os_firewall_untouched"] is True

    detail_after_approve = client.get(f"/api/incidents/{inc_high_id}", headers=analyst_headers)
    assert detail_after_approve.status_code == 200
    act_after = detail_after_approve.json()["response_actions"][0]
    for key in ("recommendation_rationale", "expected_outcome", "potential_impact", "recommended_actions"):
        assert act_after[key] is not None and act_after[key] != ""

    # Critical-risk incident -> admin rejection path
    wf_crit = execute_and_persist_workflow(
        {
            "event_uid": "func-crit-ddos",
            "source_type": "api",
            "source_ip": "93.184.216.13",
            "destination_ip": "10.0.0.10",
            "destination_port": 443,
            "protocol": "TCP",
            "raw_features": {"Destination Port": 443},
        },
        db=db,
    )
    inc_crit_id = wf_crit["incident_id"]
    rej_resp = client.post(
        f"/api/incidents/{inc_crit_id}/reject",
        headers=admin_headers,
        json={"reason": "Functional validation rejection"},
    )
    assert rej_resp.status_code == 200
    assert rej_resp.json()["incident_status"] == "rejected"
    assert db.query(ApprovalAuditLog).filter(ApprovalAuditLog.incident_id == inc_crit_id).count() >= 2

    # Legacy incident compatibility (no new metadata keys in details)
    legacy_ev = NetworkEvent(
        event_uid="func-legacy-ev",
        source_type="api",
        source_ip="93.184.216.14",
        destination_ip="10.0.0.10",
        destination_port=80,
        protocol="TCP",
        event_timestamp=datetime.now(timezone.utc),
        raw_features={},
        status="processed",
    )
    db.add(legacy_ev)
    db.flush()
    legacy_inc = Incident(
        incident_uid="INC-LEGACY-COMPAT",
        event_id=legacy_ev.id,
        title="Legacy DDoS",
        attack_category="DDoS",
        severity="High",
        status="pending_approval",
        summary="Legacy incident without enriched metadata.",
        report_json={},
    )
    db.add(legacy_inc)
    db.flush()
    db.add(
        ResponseAction(
            incident_id=legacy_inc.id,
            action_type="simulate_block_ip",
            target_ip="93.184.216.14",
            policy_allowed=True,
            policy_reason="Legacy record",
            simulation_mode=True,
            requires_approval=True,
            approval_status="pending",
            execution_status="pending",
            details={"executed": False, "execution_status": "pending"},
        )
    )
    db.commit()

    legacy_detail = client.get(f"/api/incidents/{legacy_inc.id}", headers=analyst_headers)
    assert legacy_detail.status_code == 200
    legacy_act = legacy_detail.json()["response_actions"][0]
    assert legacy_act["recommendation_rationale"] is None
    assert legacy_act["expected_outcome"] is None
    assert legacy_act["potential_impact"] is None
