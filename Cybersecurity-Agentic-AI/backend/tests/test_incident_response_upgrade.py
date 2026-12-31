"""Tests for upgraded Incident Response playbooks, verification, timeline, RBAC, and lifecycle."""

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from database.connection import Base, get_db
from main import app
from security.playbooks import get_response_playbook


@pytest.fixture()
def isolated_client():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

    def override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    yield TestClient(app)
    app.dependency_overrides.clear()


def _auth_header(client: TestClient, username: str, role: str) -> dict[str, str]:
    client.post(
        "/api/auth/register",
        json={
            "username": username,
            "email": f"{username}@example.com",
            "password": "StrongPassword123!",
            "role": role,
        },
    )
    res = client.post(
        "/api/auth/login",
        json={"username_or_email": username, "password": "StrongPassword123!"},
    )
    return {"Authorization": f"Bearer {res.json()['access_token']}"}


@pytest.mark.parametrize(
    "category,expected_pb_id,is_malicious",
    [
        ("DDoS", "PB-DDOS-01", True),
        ("DoS", "PB-DOS-01", True),
        ("Brute Force", "PB-BF-01", True),
        ("Web Attack – SQL Injection", "PB-WEB-SQLI-01", True),
        ("Web Attack – XSS", "PB-WEB-XSS-01", True),
        ("PortScan", "PB-SCAN-01", True),
        ("BENIGN", "PB-BENIGN-01", False),
        ("UNCERTAIN", "PB-UNCERTAIN-01", None),
    ],
)
def test_playbooks_cover_attack_categories_and_safe_cases(category, expected_pb_id, is_malicious):
    pb = get_response_playbook(
        category,
        severity="High" if is_malicious else "Low",
        source_ip="198.51.100.25",
        ml_confidence=0.91 if is_malicious else 0.85,
        is_malicious=is_malicious,
    )
    assert pb["playbook_id"] == expected_pb_id
    assert pb["simulation_only"] is True
    assert len(pb["investigation_steps"]) >= 1
    assert len(pb["mitigation_recommendations"]) >= 1
    assert len(pb["evidence_basis"]) >= 1

    # Missing source IP must exclude IP-blocking mitigations
    pb_no_ip = get_response_playbook(category, source_ip="0.0.0.0", is_malicious=is_malicious)
    assert all("block" not in m.lower() for m in pb_no_ip["mitigation_recommendations"])


def test_incident_approval_verification_timeline_and_duplicate_guards(isolated_client, monkeypatch):
    analyst_h = _auth_header(isolated_client, "ir_analyst", "analyst")
    admin_h = _auth_header(isolated_client, "ir_admin", "admin")

    from agents.detection_agent import ThreatDetectionAgent

    monkeypatch.setattr(
        ThreatDetectionAgent,
        "run",
        lambda self, event, model_path=None: {
            "model_name": "cicids2017_xgb_200k_clean",
            "model_version": "1.0.0",
            "is_malicious": True,
            "predicted_label": "DDoS",
            "attack_category": "DDoS",
            "confidence": 0.92,
            "class_probabilities": {"DDoS": 0.92},
            "inference_time_ms": 2.0,
            "low_feature_coverage": False,
        },
    )

    run_res = isolated_client.post(
        "/api/agents/run",
        headers=analyst_h,
        json={
            "source_type": "api",
            "raw_event": {
                "event_uid": "ir-upgrade-ddos-1",
                "source_ip": "8.8.4.4",
                "destination_ip": "10.0.0.10",
                "destination_port": 80,
                "protocol": "TCP",
                "raw_features": {"Destination Port": 80, "Flow Duration": 12000},
            },
        },
    )
    assert run_res.status_code == 200, run_res.text
    event_id = run_res.json()["event_id"]
    inc_id = run_res.json()["incident_id"]

    # Analyst cannot approve or reject
    assert isolated_client.post(f"/api/incidents/{inc_id}/approve", headers=analyst_h).status_code == 403
    assert (
        isolated_client.post(
            f"/api/incidents/{inc_id}/reject",
            headers=analyst_h,
            json={"reason": "Analyst attempt"},
        ).status_code
        == 403
    )

    # Admin approves -> simulated_success + verified_simulation
    app_res = isolated_client.post(
        f"/api/incidents/{inc_id}/approve",
        headers=admin_h,
        json={"reason": "Confirmed high-risk DDoS simulation"},
    )
    assert app_res.status_code == 200
    assert app_res.json()["incident_status"] == "simulated_response"
    assert app_res.json()["is_actual_containment"] is False

    # Duplicate approve or reject -> 400
    assert isolated_client.post(f"/api/incidents/{inc_id}/approve", headers=admin_h).status_code == 400
    assert (
        isolated_client.post(
            f"/api/incidents/{inc_id}/reject",
            headers=admin_h,
            json={"reason": "Duplicate"},
        ).status_code
        == 400
    )

    # Retrieve by-event -> playbook, verification, and chronological timeline
    by_ev = isolated_client.get(f"/api/incidents/by-event/{event_id}", headers=analyst_h)
    assert by_ev.status_code == 200
    assert by_ev.json()["found"] is True
    inc = by_ev.json()["incident"]
    assert inc["playbook"]["playbook_id"] == "PB-DDOS-01"
    assert inc["response_actions"][0]["details"]["lifecycle_state"] == "simulated_success"
    ver = inc["response_actions"][0]["details"]["verification"]
    assert ver["verification_outcome"] == "verified_simulation"
    assert ver["attack_stopped"] is False
    assert ver["os_firewall_untouched"] is True

    stages = [item["stage"] for item in inc["timeline"]]
    assert "detection" in stages
    assert "investigation" in stages
    assert "risk_assessment" in stages
    assert "recommendation" in stages
    assert "approval_or_rejection" in stages
    assert "simulated_execution" in stages
    assert "verification" in stages
