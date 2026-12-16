"""Tests for simplified malicious-only Incident Response list and attack-specific guidance."""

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
    DetectionResult,
    Incident,
    Investigation,
    NetworkEvent,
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
        json={"username": username, "email": f"{username}@example.edu", "password": "StrongPassword123", "role": "analyst"},
    )
    assert reg.status_code == 201, reg.text
    resp = client.post("/api/auth/login", json={"username_or_email": username, "password": "StrongPassword123"})
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def _seed_incident(
    db,
    *,
    uid: str,
    src_ip: str,
    dst_ip: str,
    dst_port: int,
    attack_category: str,
    predicted_label: str | None,
    is_malicious: bool | None,
    confidence: float | None,
    severity: str,
    risk_score: float,
    low_cov: bool = False,
) -> Incident:
    ev = NetworkEvent(
        event_uid=f"ev-{uid}",
        source_type="csv",
        source_ip=src_ip,
        destination_ip=dst_ip,
        destination_port=dst_port,
        protocol="TCP",
        event_timestamp=datetime.now(timezone.utc),
        raw_features={"Destination Port": dst_port},
        status="processed",
    )
    db.add(ev)
    db.flush()

    if predicted_label is not None and is_malicious is not None and confidence is not None:
        det = DetectionResult(
            event_id=ev.id,
            model_name="xgb",
            model_version="1.0.0",
            is_malicious=is_malicious,
            predicted_label=predicted_label,
            attack_category=attack_category,
            confidence=confidence,
            class_probabilities={predicted_label: confidence},
            inference_time_ms=1.0,
        )
        db.add(det)
        db.flush()
    else:
        det = None

    inv = Investigation(
        event_id=ev.id,
        detection_id=det.id if det else None,
        source_ip=src_ip,
        destination_ip=dst_ip,
        repeated_pattern_count=1,
        evidence={
            "observed_network_evidence": {"source_ip": src_ip, "destination_ip": dst_ip},
            "inferred_findings": {"low_feature_coverage": low_cov},
        },
        mitre_tactics=[],
        mitre_techniques=[],
        unavailable_data=["full_packet_payload_pcap"],
        summary=f"Investigation for {attack_category} from {src_ip}.",
        llm_used=False,
    )
    db.add(inv)
    db.flush()

    if det is not None:
        risk = RiskAssessment(
            detection_id=det.id,
            investigation_id=inv.id,
            risk_score=risk_score,
            risk_level=severity,
            score_breakdown={"low_feature_coverage": low_cov},
            explanation=f"Risk {risk_score}/100 ({severity}) for {attack_category}.",
        )
        db.add(risk)
        db.flush()
    else:
        risk = None

    inc = Incident(
        incident_uid=uid,
        event_id=ev.id,
        investigation_id=inv.id,
        risk_assessment_id=risk.id if risk else None,
        title=f"{attack_category} from {src_ip}",
        attack_category=attack_category,
        severity=severity,
        status="open",
        summary=f"Incident {uid}",
        report_json={},
    )
    db.add(inc)
    db.commit()
    db.refresh(inc)
    return inc


def test_malicious_only_list_and_attack_specific_response_guidance(isolated_db):
    """Verify malicious_only filtering and per-incident attack-specific response recommendations."""
    db = isolated_db
    client = TestClient(app)
    headers = _auth_header(client, "ir_analyst")

    inc_ddos = _seed_incident(
        db,
        uid="INC-DDOS1",
        src_ip="93.184.216.10",
        dst_ip="10.0.0.10",
        dst_port=80,
        attack_category="DDoS",
        predicted_label="DDoS",
        is_malicious=True,
        confidence=0.96,
        severity="Critical",
        risk_score=88.0,
    )
    inc_brute = _seed_incident(
        db,
        uid="INC-BRUTE1",
        src_ip="93.184.216.20",
        dst_ip="10.0.0.20",
        dst_port=22,
        attack_category="Brute Force",
        predicted_label="SSH-Patator",
        is_malicious=True,
        confidence=0.89,
        severity="High",
        risk_score=67.0,
        low_cov=True,
    )
    inc_web = _seed_incident(
        db,
        uid="INC-WEB1",
        src_ip="93.184.216.30",
        dst_ip="10.0.0.30",
        dst_port=443,
        attack_category="Web Attack",
        predicted_label="Web Attack - XSS",
        is_malicious=True,
        confidence=0.84,
        severity="High",
        risk_score=68.0,
    )
    # Benign and unevaluated records that MUST be excluded when malicious_only=true
    _seed_incident(
        db,
        uid="INC-BENIGN1",
        src_ip="10.0.0.5",
        dst_ip="10.0.0.6",
        dst_port=443,
        attack_category="Normal",
        predicted_label="BENIGN",
        is_malicious=False,
        confidence=0.99,
        severity="Low",
        risk_score=0.0,
    )
    _seed_incident(
        db,
        uid="INC-UNEVAL1",
        src_ip="10.0.0.7",
        dst_ip="10.0.0.8",
        dst_port=80,
        attack_category="Suspicious",
        predicted_label=None,
        is_malicious=None,
        confidence=None,
        severity="Low",
        risk_score=0.0,
    )

    # 1. Malicious-only list excludes BENIGN & unevaluated
    list_resp = client.get("/api/incidents?malicious_only=true", headers=headers)
    assert list_resp.status_code == 200, list_resp.text
    items = list_resp.json()["items"]
    uids = {item["incident_uid"] for item in items}
    assert uids == {"INC-DDOS1", "INC-BRUTE1", "INC-WEB1"}
    for item in items:
        assert item["is_malicious"] is True
        assert item["confidence"] is not None
        assert item["destination_ip"] is not None

    # 2. Each Response button detail fetch returns its own plain-English 6-section guidance
    r_ddos = client.get(f"/api/incidents/{inc_ddos.id}", headers=headers)
    assert r_ddos.status_code == 200
    d_ddos = r_ddos.json()
    assert d_ddos["id"] == inc_ddos.id
    sol_ddos = d_ddos["recommended_solution"]
    assert sol_ddos["attack_title"] == "Distributed Denial of Service (DDoS) Flood"
    assert "93.184.216.10" in sol_ddos["what_happened"]
    assert "offline" in sol_ddos["why_dangerous"].lower() or "bandwidth" in sol_ddos["why_dangerous"].lower()
    assert len(sol_ddos["what_should_you_do"]) >= 4
    assert "because" in " ".join(sol_ddos["what_should_you_do"]).lower() or "so you" in " ".join(sol_ddos["what_should_you_do"]).lower()
    assert sol_ddos["how_it_helps"]
    assert "not a guaranteed confirmation" in sol_ddos["important_observation"].lower()

    r_brute = client.get(f"/api/incidents/{inc_brute.id}", headers=headers)
    assert r_brute.status_code == 200
    d_brute = r_brute.json()
    assert d_brute["id"] == inc_brute.id
    sol_brute = d_brute["recommended_solution"]
    assert sol_brute["attack_title"] == "Brute-Force Login Attempt"
    assert "93.184.216.20" in sol_brute["what_happened"]
    assert any("authentication logs" in s.lower() for s in sol_brute["what_should_you_do"])
    assert "partial network telemetry" in sol_brute["important_observation"].lower()
    assert "low_feature_coverage" not in sol_brute["important_observation"]
    assert "full_packet_payload_pcap" not in sol_brute["important_observation"]

    r_web = client.get(f"/api/incidents/{inc_web.id}", headers=headers)
    assert r_web.status_code == 200
    d_web = r_web.json()
    assert d_web["id"] == inc_web.id
    sol_web = d_web["recommended_solution"]
    assert sol_web["attack_title"] == "Web Application Attack Attempt"
    assert "93.184.216.30" in sol_web["what_happened"]
    assert any("input validation" in s.lower() for s in sol_web["what_should_you_do"])
    assert "93.184.216.10" not in sol_web["what_happened"]

    # 3. Error handling for missing incident & unauthenticated access
    assert client.get("/api/incidents/999999", headers=headers).status_code == 404
    assert client.get("/api/incidents?malicious_only=true").status_code == 401
