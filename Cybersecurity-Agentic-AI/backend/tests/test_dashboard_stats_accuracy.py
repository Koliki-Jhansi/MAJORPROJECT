"""Tests for accurate, deduplicated Dashboard KPI counts in GET /api/dashboard/stats."""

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
from database.models import DetectionResult, Incident, NetworkEvent  # noqa: E402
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


def test_dashboard_stats_empty_database(isolated_db):
    """Empty database returns 0 counts and empty chart structures cleanly."""
    client = TestClient(app)
    headers = _auth_header(client, "dash_empty")
    resp = client.get("/api/dashboard/stats", headers=headers)
    assert resp.status_code == 200
    stats = resp.json()
    assert stats["total_events"] == 0
    assert stats["malicious_events"] == 0
    assert stats["normal_events"] == 0
    assert stats["total_attack_classifications"] == 0
    assert stats["critical_incidents"] == 0
    assert stats["high_risk_incidents"] == 0
    assert stats["attack_distribution"] == {}
    assert stats["traffic_timeline"] == []
    assert stats["incident_severity_distribution"] == {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}


def test_dashboard_stats_avoid_double_counting_and_exclude_unevaluated(isolated_db):
    """Verify distinct event counts, unevaluated exclusion, attack classifications, timeline, and severity counts."""
    db = isolated_db
    client = TestClient(app)
    headers = _auth_header(client, "dash_analyst")

    # 1. Malicious event with TWO DetectionResult rows (must be counted ONCE in malicious_events)
    ev_mal = NetworkEvent(
        event_uid="dash-ev-mal",
        source_type="csv",
        source_ip="93.184.216.10",
        destination_ip="10.0.0.10",
        destination_port=80,
        protocol="TCP",
        event_timestamp=datetime.now(timezone.utc),
        raw_features={"Destination Port": 80},
        status="processed",
    )
    # 2. Benign event with ONE DetectionResult row
    ev_benign = NetworkEvent(
        event_uid="dash-ev-benign",
        source_type="csv",
        source_ip="10.0.0.2",
        destination_ip="10.0.0.10",
        destination_port=443,
        protocol="TCP",
        event_timestamp=datetime.now(timezone.utc),
        raw_features={"Destination Port": 443},
        status="processed",
    )
    # 3. Unevaluated event (NO DetectionResult row)
    ev_uneval = NetworkEvent(
        event_uid="dash-ev-uneval",
        source_type="csv",
        source_ip="10.0.0.3",
        destination_ip="10.0.0.10",
        destination_port=22,
        protocol="TCP",
        event_timestamp=datetime.now(timezone.utc),
        raw_features={"Destination Port": 22},
        status="ingested",
    )
    db.add_all([ev_mal, ev_benign, ev_uneval])
    db.flush()

    db.add_all(
        [
            DetectionResult(
                event_id=ev_mal.id,
                model_name="xgb",
                model_version="1.0.0",
                is_malicious=True,
                predicted_label="DDoS",
                attack_category="DDoS",
                confidence=0.92,
                class_probabilities={"DDoS": 0.92},
                inference_time_ms=1.0,
            ),
            DetectionResult(
                event_id=ev_mal.id,
                model_name="xgb",
                model_version="1.0.0",
                is_malicious=True,
                predicted_label="DDoS",
                attack_category="DDoS",
                confidence=0.95,
                class_probabilities={"DDoS": 0.95},
                inference_time_ms=1.0,
            ),
            DetectionResult(
                event_id=ev_benign.id,
                model_name="xgb",
                model_version="1.0.0",
                is_malicious=False,
                predicted_label="BENIGN",
                attack_category="Normal",
                confidence=0.99,
                class_probabilities={"BENIGN": 0.99},
                inference_time_ms=1.0,
            ),
        ]
    )
    db.add_all(
        [
            Incident(
                incident_uid="INC-DASH-CRIT",
                event_id=ev_mal.id,
                title="DDoS Critical",
                attack_category="DDoS",
                severity="Critical",
                status="open",
                summary="Critical",
                report_json={},
            ),
            Incident(
                incident_uid="INC-DASH-HIGH",
                event_id=ev_mal.id,
                title="DDoS High",
                attack_category="DDoS",
                severity="High",
                status="open",
                summary="High",
                report_json={},
            ),
        ]
    )
    db.commit()

    resp = client.get("/api/dashboard/stats", headers=headers)
    assert resp.status_code == 200, resp.text
    stats = resp.json()
    assert stats["total_events"] == 3
    assert stats["malicious_events"] == 1
    assert stats["normal_events"] == 1
    assert stats["total_attack_classifications"] == 2
    assert stats["critical_incidents"] == 1
    assert stats["high_risk_incidents"] == 1
    assert stats["attack_distribution"] == {"DDoS": 1}
    assert stats["incident_severity_distribution"] == {"Critical": 1, "High": 1, "Medium": 0, "Low": 0}
    assert sum(b["count"] for b in stats["traffic_timeline"]) == 3

    # Dynamic update: adding a Medium incident updates incident_severity_distribution immediately
    db.add(
        Incident(
            incident_uid="INC-DASH-MED",
            event_id=ev_mal.id,
            title="DDoS Medium",
            attack_category="DDoS",
            severity="Medium",
            status="open",
            summary="Medium",
            report_json={},
        )
    )
    db.commit()
    stats2 = client.get("/api/dashboard/stats", headers=headers).json()
    assert stats2["incident_severity_distribution"]["Medium"] == 1
