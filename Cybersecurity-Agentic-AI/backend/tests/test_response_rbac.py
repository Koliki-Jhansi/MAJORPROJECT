"""RBAC and policy-guardrail tests for /api/response/simulate and incident approval."""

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
from database.models import Incident, NetworkEvent, ResponseAction  # noqa: E402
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


def _seed_incident(db, source_ip: str = "93.184.216.55", severity: str = "High") -> Incident:
    event = NetworkEvent(
        event_uid=f"rbac-ev-{source_ip}-{datetime.now(timezone.utc).timestamp()}",
        source_type="api",
        source_ip=source_ip,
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
        incident_uid=f"INC-RBAC-{event.id}",
        event_id=event.id,
        title=f"DDoS detected from {source_ip}",
        attack_category="DDoS",
        severity=severity,
        status="pending_approval",
        summary="Test incident for response RBAC.",
        report_json={},
    )
    db.add(inc)
    db.commit()
    db.refresh(inc)
    return inc


def test_response_simulate_rbac_and_policy_guardrails(test_db_session):
    """Verify 401 unauth, 403 analyst high-impact approval, admin approval, low-impact auto-approval, and protected IPs."""
    db = test_db_session
    inc = _seed_incident(db, source_ip="93.184.216.55", severity="High")
    client = TestClient(app)

    # 1. Unauthenticated requests return 401
    unauth = client.post(
        "/api/response/simulate",
        json={"incident_id": inc.id, "action_type": "simulate_block_ip", "approved": True},
    )
    assert unauth.status_code == 401

    analyst_headers = _auth_header(client, "soc_analyst", "analyst")
    admin_headers = _auth_header(client, "soc_admin", "admin")

    # 2. Analyst attempting high-impact approval receives 403 and no ResponseAction is persisted
    analyst_approve = client.post(
        "/api/response/simulate",
        headers=analyst_headers,
        json={
            "incident_id": inc.id,
            "action_type": "simulate_block_ip",
            "target_ip": "93.184.216.55",
            "approved": True,
        },
    )
    assert analyst_approve.status_code == 403
    assert db.query(ResponseAction).filter(ResponseAction.incident_id == inc.id).count() == 0

    # 3. Analyst requesting high-impact action with approved=False queues pending action
    analyst_queue = client.post(
        "/api/response/simulate",
        headers=analyst_headers,
        json={
            "incident_id": inc.id,
            "action_type": "simulate_block_ip",
            "target_ip": "93.184.216.55",
            "approved": False,
        },
    )
    assert analyst_queue.status_code == 201
    assert analyst_queue.json()["approval_status"] == "pending"
    assert analyst_queue.json()["execution_status"] == "pending"

    # Analyst cannot approve/reject the queued incident action
    assert client.post(f"/api/incidents/{inc.id}/approve", headers=analyst_headers).status_code == 403
    assert client.post(f"/api/incidents/{inc.id}/reject", headers=analyst_headers).status_code == 403

    # 4. Admin can approve the queued incident via /approve (simulation mode preserved, never "contained")
    admin_inc_approve = client.post(
        f"/api/incidents/{inc.id}/approve",
        headers=admin_headers,
        json={"reason": "Verified high-confidence DDoS; approved simulated containment."},
    )
    assert admin_inc_approve.status_code == 200
    approve_body = admin_inc_approve.json()
    assert approve_body["incident_status"] == "simulated_response"
    assert approve_body["is_actual_containment"] is False
    assert approve_body["approved_by"] == "soc_admin"
    assert approve_body["reason"] == "Verified high-confidence DDoS; approved simulated containment."
    action_details = approve_body["actions"][0]["details"]
    assert action_details["simulation_mode"] is True
    assert action_details["is_actual_containment"] is False
    assert action_details["host_firewall_modified"] is False
    assert action_details["verification"]["os_firewall_untouched"] is True

    # Auditable approval history is recorded and exposed
    audit_resp = client.get(f"/api/incidents/{inc.id}/approval-history", headers=analyst_headers)
    assert audit_resp.status_code == 200
    audit_items = audit_resp.json()["items"]
    assert len(audit_items) >= 2
    assert audit_items[-1]["actor_username"] == "soc_admin"
    assert audit_items[-1]["actor_role"] == "admin"
    assert audit_items[-1]["decision"] == "approved"
    assert audit_items[-1]["new_incident_status"] == "simulated_response"
    assert audit_items[-1]["reason"] == "Verified high-confidence DDoS; approved simulated containment."

    detail_resp = client.get(f"/api/incidents/{inc.id}", headers=analyst_headers)
    assert detail_resp.status_code == 200
    assert detail_resp.json()["is_actual_containment"] is False
    assert detail_resp.json()["response_actions"][0]["approved_by_username"] == "soc_admin"
    assert len(detail_resp.json()["approval_history"]) >= 2

    # 5. Admin can also approve high-impact action directly via /api/response/simulate
    admin_sim = client.post(
        "/api/response/simulate",
        headers=admin_headers,
        json={
            "incident_id": inc.id,
            "action_type": "simulate_block_ip",
            "target_ip": "93.184.216.55",
            "approved": True,
        },
    )
    assert admin_sim.status_code == 201
    assert admin_sim.json()["approval_status"] == "approved"
    assert admin_sim.json()["execution_status"] == "simulated"
    assert admin_sim.json()["details"]["simulation_mode"] is True

    # 6. Low-impact actions remain auto-approved for analysts
    low_impact = client.post(
        "/api/response/simulate",
        headers=analyst_headers,
        json={
            "incident_id": inc.id,
            "action_type": "notify_admin",
            "approved": False,
        },
    )
    assert low_impact.status_code == 201
    assert low_impact.json()["approval_status"] == "auto_approved"
    assert low_impact.json()["execution_status"] == "simulated"
    assert low_impact.json()["details"]["simulation_mode"] is True

    # 7. Protected IPs remain blocked by policy even with admin approved=True
    for protected_ip in ("127.0.0.1", "0.0.0.0"):
        blocked = client.post(
            "/api/response/simulate",
            headers=admin_headers,
            json={
                "incident_id": inc.id,
                "action_type": "simulate_block_ip",
                "target_ip": protected_ip,
                "approved": True,
            },
        )
        assert blocked.status_code == 201
        assert blocked.json()["policy_allowed"] is False
        assert blocked.json()["approval_status"] == "rejected_by_policy"
        assert blocked.json()["execution_status"] == "skipped"


def test_workflow_run_and_batch_approval_rbac(test_db_session, monkeypatch):
    """Verify analysts cannot bypass admin approval via approved=True on /run or /process-batch."""
    from agents.detection_agent import ThreatDetectionAgent

    db = test_db_session
    client = TestClient(app)

    # Seed two ingested events for batch tests
    ev1 = NetworkEvent(
        event_uid="wf-rbac-batch-1",
        source_type="api",
        source_ip="93.184.216.71",
        destination_ip="10.0.0.20",
        destination_port=80,
        protocol="TCP",
        event_timestamp=datetime.now(timezone.utc),
        raw_features={"Destination Port": 80},
        status="ingested",
    )
    ev2 = NetworkEvent(
        event_uid="wf-rbac-batch-2",
        source_type="api",
        source_ip="93.184.216.72",
        destination_ip="10.0.0.20",
        destination_port=80,
        protocol="TCP",
        event_timestamp=datetime.now(timezone.utc),
        raw_features={"Destination Port": 80},
        status="ingested",
    )
    db.add_all([ev1, ev2])
    db.commit()
    db.refresh(ev1)
    db.refresh(ev2)

    # Mock ThreatDetectionAgent.run to return high-confidence DDoS (triggers simulate_block_ip)
    # or Port Scanning (low risk when confidence is moderate -> low-impact auto-approval)
    def fake_detect(self, event, model_path=None):
        if event.get("source_ip") == "93.184.216.99":
            return {
                "model_name": "cicids2017_xgb_200k_clean",
                "model_version": "1.0.0",
                "is_malicious": True,
                "predicted_label": "PortScan",
                "attack_category": "Port Scanning",
                "confidence": 0.40,
                "class_probabilities": {"PortScan": 0.40},
                "inference_time_ms": 1.0,
            }
        return {
            "model_name": "cicids2017_xgb_200k_clean",
            "model_version": "1.0.0",
            "is_malicious": True,
            "predicted_label": "DDoS",
            "attack_category": "DDoS",
            "confidence": 0.99,
            "class_probabilities": {"DDoS": 0.99},
            "inference_time_ms": 1.0,
        }

    monkeypatch.setattr(ThreatDetectionAgent, "run", fake_detect)

    # 1. Unauthenticated requests return 401
    assert client.post("/api/agents/run", json={"raw_event": {"source_ip": "93.184.216.80", "destination_ip": "10.0.0.1"}}).status_code == 401
    assert client.post("/api/agents/process-batch", json={"batch_size": 5}).status_code == 401

    analyst_headers = _auth_header(client, "wf_analyst", "analyst")
    admin_headers = _auth_header(client, "wf_admin", "admin")

    # 2. Analyst with approved=True receives 403 on /api/agents/run and creates NO records
    before_events = db.query(NetworkEvent).count()
    before_incidents = db.query(Incident).count()
    before_actions = db.query(ResponseAction).count()

    r_analyst_true = client.post(
        "/api/agents/run",
        headers=analyst_headers,
        json={
            "raw_event": {"source_ip": "93.184.216.80", "destination_ip": "10.0.0.1"},
            "approved": True,
        },
    )
    assert r_analyst_true.status_code == 403
    assert db.query(NetworkEvent).count() == before_events
    assert db.query(Incident).count() == before_incidents
    assert db.query(ResponseAction).count() == before_actions

    # 3. Analyst with approved=True receives 403 on /api/agents/process-batch and claims NO batch events
    b_analyst_true = client.post(
        "/api/agents/process-batch",
        headers=analyst_headers,
        json={"batch_size": 5, "approved": True},
    )
    assert b_analyst_true.status_code == 403
    db.refresh(ev1)
    db.refresh(ev2)
    assert ev1.status == "ingested"
    assert ev2.status == "ingested"

    # 4. Analyst with approved=False can run /api/agents/run (high-risk queues pending; low-impact auto-approves)
    r_analyst_false = client.post(
        "/api/agents/run",
        headers=analyst_headers,
        json={
            "raw_event": {"source_ip": "93.184.216.81", "destination_ip": "10.0.0.1"},
            "approved": False,
        },
    )
    assert r_analyst_false.status_code == 200
    assert r_analyst_false.json()["response_action"]["approval_status"] == "pending"
    assert r_analyst_false.json()["response_action"]["execution_status"] == "pending"

    r_low_impact = client.post(
        "/api/agents/run",
        headers=analyst_headers,
        json={
            "raw_event": {"source_ip": "93.184.216.99", "destination_ip": "10.0.0.1"},
            "approved": False,
        },
    )
    assert r_low_impact.status_code == 200
    assert r_low_impact.json()["response_action"]["approval_status"] == "auto_approved"
    assert r_low_impact.json()["response_action"]["execution_status"] == "simulated"
    assert r_low_impact.json()["response_action"]["simulation_mode"] is True

    # 5. Analyst with approved=False can run /api/agents/process-batch (claims ev1, leaves pending)
    b_analyst_false = client.post(
        "/api/agents/process-batch",
        headers=analyst_headers,
        json={"batch_size": 1, "approved": False},
    )
    assert b_analyst_false.status_code == 200
    assert b_analyst_false.json()["processed"] == 1
    assert b_analyst_false.json()["remaining_unprocessed"] == 1

    # 6. Admin with approved=True can execute both /api/agents/run and /api/agents/process-batch
    r_admin_true = client.post(
        "/api/agents/run",
        headers=admin_headers,
        json={
            "raw_event": {"source_ip": "93.184.216.82", "destination_ip": "10.0.0.1"},
            "approved": True,
        },
    )
    assert r_admin_true.status_code == 200
    assert r_admin_true.json()["response_action"]["approval_status"] == "approved"
    assert r_admin_true.json()["response_action"]["execution_status"] == "simulated"
    assert r_admin_true.json()["response_action"]["simulation_mode"] is True

    b_admin_true = client.post(
        "/api/agents/process-batch",
        headers=admin_headers,
        json={"batch_size": 5, "approved": True},
    )
    assert b_admin_true.status_code == 200
    assert b_admin_true.json()["processed"] == 1
    assert b_admin_true.json()["remaining_unprocessed"] == 0
    db.refresh(ev2)
    assert ev2.status == "processed"


def test_response_agent_context_aware_recommendations_and_impact():
    """Verify ResponseAgent analyzes detection/investigation/risk context and explains outcomes/impacts."""
    from agents.response_agent import IncidentResponseAgent

    agent = IncidentResponseAgent()

    # 1. High-risk routable IP with low feature coverage -> recommends simulate_block_ip with caveat
    res_high = agent.run(
        event={"source_ip": "93.184.216.44", "destination_ip": "10.0.0.10"},
        risk={"risk_level": "High", "risk_score": 78.5},
        incident_uid="INC-CTX-1",
        detection={"attack_category": "DDoS", "confidence": 0.92, "low_feature_coverage": True},
        investigation={
            "historical_event_patterns": {
                "historical_events_from_source_ip": 3,
                "prior_malicious_detections_for_source_ip": 2,
            }
        },
        approved=False,
    )
    assert res_high["action_type"] == "simulate_block_ip"
    assert res_high["approval_status"] == "pending"
    assert res_high["simulation_mode"] is True
    assert "low feature coverage" in res_high["recommendation_rationale"].lower()
    assert res_high["expected_outcome"]
    assert res_high["potential_impact"]
    assert len(res_high["recommended_actions"]) == 3
    assert res_high["details"]["recommendation_rationale"] == res_high["recommendation_rationale"]
    assert res_high["analysis_context"]["historical_events_count"] == 3

    # 2. High-risk protected/loopback IP -> safely avoids IP blocking and recommends notify_admin
    res_protected = agent.run(
        event={"source_ip": "127.0.0.1", "destination_ip": "10.0.0.10"},
        risk={"risk_level": "Critical", "risk_score": 92.0},
        incident_uid="INC-CTX-2",
        detection={"attack_category": "DDoS", "confidence": 0.98, "low_feature_coverage": False},
        approved=False,
    )
    assert res_protected["action_type"] == "notify_admin"
    assert res_protected["policy_allowed"] is True
    assert res_protected["approval_status"] == "auto_approved"
    assert res_protected["execution_status"] == "simulated"
    assert res_protected["details"]["is_actual_containment"] is False
    assert "ineligible" in res_protected["recommendation_rationale"].lower()


@pytest.mark.parametrize(
    "bad_ip",
    [
        "203.0.113.55",    # RFC 5737 TEST-NET-3 documentation
        "198.51.100.10",   # RFC 5737 TEST-NET-2 documentation
        "192.0.2.1",       # RFC 5737 TEST-NET-1 documentation
        "2001:db8::1",     # RFC 3849 IPv6 documentation
        "10.0.0.5",        # RFC 1918 private
        "172.16.0.1",      # RFC 1918 private
        "192.168.1.10",    # RFC 1918 private
        "127.0.0.1",       # Loopback IPv4
        "::1",             # Loopback IPv6
        "169.254.1.1",     # Link-local IPv4
        "fe80::1",         # Link-local IPv6
        "224.0.0.1",       # Multicast IPv4
        "0.0.0.0",         # Unspecified IPv4
        "240.0.0.1",       # Reserved IPv4
        "not-an-ip",       # Invalid syntax
    ],
)
def test_non_global_documentation_and_invalid_ips_blocked_and_fallback_to_notify_admin(bad_ip):
    """Verify non-global, documentation, private, loopback, link-local, multicast, reserved, and invalid IPs are rejected for blocking and fall back to notify_admin."""
    from agents.response_agent import IncidentResponseAgent
    from security.policies import evaluate_response_policy

    decision = evaluate_response_policy("simulate_block_ip", "High", bad_ip)
    assert decision.policy_allowed is False
    assert decision.simulation_mode is True

    agent_res = IncidentResponseAgent().run(
        event={"source_ip": bad_ip, "destination_ip": "10.0.0.10"},
        risk={"risk_level": "High", "risk_score": 82.0},
        incident_uid=f"INC-IP-GUARD-{bad_ip}",
        detection={"attack_category": "DDoS", "confidence": 0.95},
        approved=False,
    )
    assert agent_res["action_type"] == "notify_admin"
    assert agent_res["policy_allowed"] is True
    assert agent_res["execution_status"] == "simulated"
    assert agent_res["details"]["is_actual_containment"] is False
    assert "falling back to notify_admin" in agent_res["recommendation_rationale"].lower()


