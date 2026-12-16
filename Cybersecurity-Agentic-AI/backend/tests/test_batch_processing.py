"""Tests for controlled batch processing of previously ingested network events."""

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
from database.models import AgentExecutionLog, DetectionResult, Incident, NetworkEvent  # noqa: E402
from main import app  # noqa: E402


@pytest.fixture()
def test_db_session():
    """Provide an isolated in-memory SQLite database session for batch processing tests."""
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
        yield db, test_engine
    finally:
        db.close()
        app.dependency_overrides.clear()
        Base.metadata.drop_all(bind=test_engine)


def _register_and_login(client: TestClient, username: str = "batch_analyst") -> dict[str, str]:
    client.post(
        "/api/auth/register",
        json={
            "username": username,
            "email": f"{username}@example.edu",
            "password": "StrongPassword123",
            "role": "analyst",
        },
    )
    token = client.post(
        "/api/auth/login",
        json={"username_or_email": username, "password": "StrongPassword123"},
    ).json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def _seed_ingested_event(db, uid_suffix: str, dst_port: int = 443) -> NetworkEvent:
    row = NetworkEvent(
        event_uid=f"batch-uid-{uid_suffix}",
        source_type="csv",
        source_ip="0.0.0.0",
        destination_ip="0.0.0.0",
        source_port=None,
        destination_port=dst_port,
        protocol="TCP",
        event_timestamp=datetime.now(timezone.utc),
        raw_features={"Destination Port": dst_port, "Flow Duration": 1000, "Label": "BENIGN"},
        status="ingested",
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


def test_batch_processing_auth_and_validation(test_db_session):
    """Verify authentication requirement and bounded batch_size validation."""
    client = TestClient(app)

    unauth = client.post("/api/agents/process-batch", json={"batch_size": 10})
    assert unauth.status_code == 401

    headers = _register_and_login(client, "batch_auth")
    bad_low = client.post("/api/agents/process-batch", headers=headers, json={"batch_size": 0})
    assert bad_low.status_code == 422

    bad_high = client.post("/api/agents/process-batch", headers=headers, json={"batch_size": 51})
    assert bad_high.status_code == 422


def test_batch_processing_empty_eligible_list(test_db_session):
    """Verify empty eligible-event list returns clean zero counts."""
    client = TestClient(app)
    headers = _register_and_login(client, "batch_empty")

    resp = client.post("/api/agents/process-batch", headers=headers, json={"batch_size": 10})
    assert resp.status_code == 200
    body = resp.json()
    assert body["total_eligible"] == 0
    assert body["attempted"] == 0
    assert body["processed"] == 0
    assert body["failed"] == 0
    assert body["skipped"] == 0
    assert body["remaining_unprocessed"] == 0
    assert body["results"] == []


def test_batch_processing_success_counts_and_benign_short_circuit(test_db_session, monkeypatch):
    """Verify bounded batch processing, accurate counts, benign short-circuit, and no duplicate detections."""
    db, _ = test_db_session
    e1 = _seed_ingested_event(db, "1", 443)
    e2 = _seed_ingested_event(db, "2", 80)
    e3 = _seed_ingested_event(db, "3", 22)

    from agents.detection_agent import ThreatDetectionAgent

    def fake_detect(self, event, model_path=None):
        return {
            "model_name": "cicids2017_xgb_200k_clean",
            "model_version": "1.0.0",
            "is_malicious": False,
            "predicted_label": "BENIGN",
            "attack_category": "Normal",
            "confidence": 0.99,
            "class_probabilities": {"BENIGN": 0.99},
            "inference_time_ms": 1.2,
        }

    monkeypatch.setattr(ThreatDetectionAgent, "run", fake_detect)

    client = TestClient(app)
    headers = _register_and_login(client, "batch_counts")

    # First batch of 2 out of 3
    r1 = client.post("/api/agents/process-batch", headers=headers, json={"batch_size": 2})
    assert r1.status_code == 200
    b1 = r1.json()
    assert b1["total_eligible"] == 3
    assert b1["attempted"] == 2
    assert b1["processed"] == 2
    assert b1["failed"] == 0
    assert b1["skipped"] == 0
    assert b1["remaining_unprocessed"] == 1
    assert len(b1["results"]) == 2

    # Benign short-circuit: only MonitoringAgent + DetectionAgent logs per event, 0 incidents
    assert db.query(Incident).count() == 0
    assert db.query(DetectionResult).count() == 2
    assert db.query(AgentExecutionLog).count() == 4

    # Second batch processes the remaining 1
    r2 = client.post("/api/agents/process-batch", headers=headers, json={"batch_size": 5})
    assert r2.status_code == 200
    b2 = r2.json()
    assert b2["total_eligible"] == 1
    assert b2["attempted"] == 1
    assert b2["processed"] == 1
    assert b2["remaining_unprocessed"] == 0
    assert db.query(DetectionResult).count() == 3

    # Third batch finds nothing eligible and creates no duplicate DetectionResults
    r3 = client.post("/api/agents/process-batch", headers=headers, json={"batch_size": 5})
    assert r3.status_code == 200
    assert r3.json()["processed"] == 0
    assert db.query(DetectionResult).count() == 3
    for ev_id in (e1.id, e2.id, e3.id):
        assert db.query(DetectionResult).filter(DetectionResult.event_id == ev_id).count() == 1


def test_batch_processing_partial_failure_and_duplicate_prevention(test_db_session, monkeypatch):
    """Verify individual failures are sanitized without losing other events, and existing detections are skipped."""
    db, _ = test_db_session
    e_ok = _seed_ingested_event(db, "ok", 443)
    e_fail = _seed_ingested_event(db, "fail", 8080)
    e_dup = _seed_ingested_event(db, "dup", 22)
    e_locked = _seed_ingested_event(db, "locked", 53)
    e_locked.status = "processing"
    db.commit()

    # Pre-seed a DetectionResult on e_dup even though its status is still 'ingested'
    db.add(
        DetectionResult(
            event_id=e_dup.id,
            model_name="cicids2017_xgb_200k_clean",
            model_version="1.0.0",
            is_malicious=False,
            predicted_label="BENIGN",
            attack_category="Normal",
            confidence=0.95,
            class_probabilities={"BENIGN": 0.95},
            inference_time_ms=1.0,
        )
    )
    db.commit()

    from agents.detection_agent import ThreatDetectionAgent

    def fake_detect(self, event, model_path=None):
        if event.get("event_uid") == e_fail.event_uid:
            raise RuntimeError("postgresql://admin:secretpass@localhost:5432/db failed")
        return {
            "model_name": "cicids2017_xgb_200k_clean",
            "model_version": "1.0.0",
            "is_malicious": False,
            "predicted_label": "BENIGN",
            "attack_category": "Normal",
            "confidence": 0.98,
            "class_probabilities": {"BENIGN": 0.98},
            "inference_time_ms": 1.1,
        }

    monkeypatch.setattr(ThreatDetectionAgent, "run", fake_detect)

    client = TestClient(app)
    headers = _register_and_login(client, "batch_partial")

    resp = client.post("/api/agents/process-batch", headers=headers, json={"batch_size": 10})
    assert resp.status_code == 200
    body = resp.json()
    assert body["processed"] == 1
    assert body["failed"] == 1
    assert body["skipped"] == 1
    assert body["remaining_unprocessed"] == 0

    fail_entry = next(r for r in body["results"] if r["event_id"] == e_fail.id)
    assert fail_entry["status"] == "failed"
    assert "secretpass" not in (fail_entry["error"] or "")

    db.refresh(e_ok)
    db.refresh(e_fail)
    db.refresh(e_locked)
    assert e_ok.status == "processed"
    assert e_fail.status == "failed"
    assert e_locked.status == "processing"
    # e_dup must still have exactly 1 DetectionResult
    assert db.query(DetectionResult).filter(DetectionResult.event_id == e_dup.id).count() == 1
