"""Tests for feature_mapper, POST /api/events/evaluate-unevaluated, and event detail eligibility."""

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
from ml.feature_mapper import MIN_EVALUATION_COVERAGE_PCT, normalize_and_derive_features  # noqa: E402
from ml.predict import load_trained_bundle  # noqa: E402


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
        json={
            "username": username,
            "email": f"{username}@example.edu",
            "password": "StrongPassword123",
            "role": "analyst",
        },
    )
    assert reg.status_code == 201, reg.text
    resp = client.post(
        "/api/auth/login",
        json={"username_or_email": username, "password": "StrongPassword123"},
    )
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def test_feature_mapper_alias_and_safe_derivation():
    """Verify alias normalization, safe mathematical derivations, and no zero-filling."""
    expected_features = list(load_trained_bundle()["feature_columns"])
    raw = {
        "Dst Port": 443,
        "Flow Duration": 2_000_000,  # 2 seconds in microseconds
        "Tot Fwd Pkts": 10,
        "Tot Bwd Pkts": 5,
        "TotLen Fwd Pkts": 1500,
        "TotLen Bwd Pkts": 750,
    }
    res = normalize_and_derive_features(raw, expected_features)

    assert res["features"]["Destination Port"] == 443.0
    assert res["features"]["Total Fwd Packets"] == 10.0
    assert res["features"]["Total Backward Packets"] == 5.0
    # Derived safely from packet counts & duration
    assert pytest.approx(res["features"]["Flow Packets/s"], rel=1e-4) == 7.5
    assert pytest.approx(res["features"]["Flow Bytes/s"], rel=1e-4) == 1125.0
    assert pytest.approx(res["features"]["Avg Fwd Segment Size"], rel=1e-4) == 150.0
    assert pytest.approx(res["features"]["Avg Bwd Segment Size"], rel=1e-4) == 150.0
    assert "Flow Packets/s" in res["derived_features"]
    # Missing features must NOT be zero-filled; event remains ineligible (< 50%)
    assert res["feature_coverage_percentage"] < MIN_EVALUATION_COVERAGE_PCT
    assert res["is_eligible"] is False
    assert "Flow IAT Mean" in res["missing_features"]
    assert "Flow IAT Mean" not in res["features"]


def test_evaluate_unevaluated_events_mixed_batch_and_deduplication(isolated_db):
    """Evaluate eligible 77-feature events, keep insufficient events unevaluated, and prevent duplicates."""
    db = isolated_db
    client = TestClient(app)
    headers = _auth_header(client, "eval_analyst")

    bundle = load_trained_bundle()
    cols = list(bundle["feature_columns"])
    medians = [float(v) for v in bundle["imputer"].statistics_]
    full_features = dict(zip(cols, medians))

    now = datetime.now(timezone.utc)
    eligible_evt = NetworkEvent(
        event_uid="eval-eligible-1",
        source_type="csv",
        source_ip="10.0.0.10",
        destination_ip="10.0.0.20",
        source_port=51234,
        destination_port=443,
        protocol="TCP",
        event_timestamp=now,
        raw_features=full_features,
        status="ingested",
    )
    incomplete_evt = NetworkEvent(
        event_uid="eval-incomplete-1",
        source_type="suricata",
        source_ip="10.0.0.11",
        destination_ip="10.0.0.21",
        source_port=51235,
        destination_port=80,
        protocol="TCP",
        event_timestamp=now,
        raw_features={"Destination Port": 80, "Flow Duration": 1000},
        status="ingested",
    )
    db.add_all([eligible_evt, incomplete_evt])
    db.commit()

    resp = client.post("/api/events/evaluate-unevaluated", headers=headers)
    assert resp.status_code == 200, resp.text
    body = resp.json()

    assert body["total_checked"] == 2
    assert body["successfully_evaluated"] == 1
    assert body["benign_predictions"] + body["malicious_predictions"] == 1
    assert body["still_unevaluated"] == 1
    assert body["failed_evaluations"] == 0
    assert len(body["unevaluated_details"]) == 1
    assert body["unevaluated_details"][0]["event_id"] == incomplete_evt.id
    assert body["unevaluated_details"][0]["missing_feature_count"] > 50

    db.expire_all()
    assert db.get(NetworkEvent, eligible_evt.id).status == "processed"
    assert db.get(NetworkEvent, incomplete_evt.id).status == "ingested"
    assert db.query(DetectionResult).filter(DetectionResult.event_id == eligible_evt.id).count() == 1
    assert db.query(DetectionResult).filter(DetectionResult.event_id == incomplete_evt.id).count() == 0

    # Re-run must not duplicate DetectionResult for eligible_evt
    resp2 = client.post("/api/events/evaluate-unevaluated", headers=headers)
    assert resp2.status_code == 200, resp2.text
    body2 = resp2.json()
    assert body2["total_checked"] == 1
    assert body2["successfully_evaluated"] == 0
    assert body2["still_unevaluated"] == 1
    assert db.query(DetectionResult).filter(DetectionResult.event_id == eligible_evt.id).count() == 1


def test_evaluate_unevaluated_malicious_creates_incident_once(isolated_db, monkeypatch):
    """Verify malicious predictions create incidents via 6-agent workflow and do not duplicate."""
    db = isolated_db
    client = TestClient(app)
    headers = _auth_header(client, "eval_mal_analyst")

    bundle = load_trained_bundle()
    cols = list(bundle["feature_columns"])
    medians = [float(v) for v in bundle["imputer"].statistics_]
    full_features = dict(zip(cols, medians))

    mal_evt = NetworkEvent(
        event_uid="eval-mal-1",
        source_type="csv",
        source_ip="198.51.100.44",
        destination_ip="10.0.0.50",
        source_port=44444,
        destination_port=80,
        protocol="TCP",
        event_timestamp=datetime.now(timezone.utc),
        raw_features=full_features,
        status="ingested",
    )
    db.add(mal_evt)
    db.commit()

    def fake_predict(_raw_features, model_path=None):
        return {
            "predicted_label": "DDoS",
            "attack_category": "DDoS",
            "is_malicious": True,
            "confidence": 0.96,
            "inference_time_ms": 2.5,
            "model_name": "cicids2017_xgb_200k_clean",
            "model_version": "1.0.0",
            "class_probabilities": {"DDoS": 0.96, "BENIGN": 0.04},
            "populated_feature_count": 77,
            "imputed_feature_count": 0,
            "total_feature_count": 77,
            "feature_coverage_percentage": 100.0,
            "low_feature_coverage": False,
            "feature_coverage_warning": None,
        }

    monkeypatch.setattr("agents.detection_agent.predict_event", fake_predict)

    resp = client.post("/api/events/evaluate-unevaluated", headers=headers)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["total_checked"] == 1
    assert body["failed_details"] == [], body
    assert body["successfully_evaluated"] == 1
    assert body["malicious_predictions"] == 1
    assert body["benign_predictions"] == 0
    assert db.query(Incident).filter(Incident.event_id == mal_evt.id).count() == 1

    # Re-running must find 0 unevaluated events
    resp2 = client.post("/api/events/evaluate-unevaluated", headers=headers)
    assert resp2.status_code == 200
    assert resp2.json()["total_checked"] == 0
    assert db.query(Incident).filter(Incident.event_id == mal_evt.id).count() == 1


def test_evaluate_unevaluated_failed_retry_and_detail_explanation(isolated_db):
    """Verify retry_failed flag and GET /api/events/{id} evaluation_eligibility explanation."""
    db = isolated_db
    client = TestClient(app)
    headers = _auth_header(client, "eval_retry_analyst")

    bundle = load_trained_bundle()
    cols = list(bundle["feature_columns"])
    medians = [float(v) for v in bundle["imputer"].statistics_]
    full_features = dict(zip(cols, medians))

    now = datetime.now(timezone.utc)
    failed_evt = NetworkEvent(
        event_uid="eval-failed-1",
        source_type="csv",
        source_ip="10.0.0.12",
        destination_ip="10.0.0.22",
        source_port=51236,
        destination_port=443,
        protocol="TCP",
        event_timestamp=now,
        raw_features=full_features,
        status="failed",
    )
    incomplete_evt = NetworkEvent(
        event_uid="eval-detail-1",
        source_type="wazuh",
        source_ip="10.0.0.13",
        destination_ip="10.0.0.23",
        source_port=51237,
        destination_port=22,
        protocol="TCP",
        event_timestamp=now,
        raw_features={"rule": {"id": "5710"}},
        status="ingested",
    )
    db.add_all([failed_evt, incomplete_evt])
    db.commit()

    # Without retry_failed, failed_evt is skipped
    resp_no_retry = client.post("/api/events/evaluate-unevaluated?retry_failed=false", headers=headers)
    assert resp_no_retry.status_code == 200
    assert resp_no_retry.json()["total_checked"] == 1
    assert resp_no_retry.json()["still_unevaluated"] == 1

    # With retry_failed=true, failed_evt is evaluated
    resp_retry = client.post("/api/events/evaluate-unevaluated?retry_failed=true", headers=headers)
    assert resp_retry.status_code == 200
    body_retry = resp_retry.json()
    assert body_retry["total_checked"] == 2
    assert body_retry["successfully_evaluated"] == 1
    assert body_retry["still_unevaluated"] == 1

    # Check event detail explanation for incomplete_evt
    detail_resp = client.get(f"/api/events/{incomplete_evt.id}", headers=headers)
    assert detail_resp.status_code == 200, detail_resp.text
    detail = detail_resp.json()
    elig = detail["evaluation_eligibility"]
    assert elig["is_eligible"] is False
    assert elig["total_feature_count"] == 77
    assert len(elig["missing_features"]) >= 75
    assert "Insufficient network information" in elig["explanation"]


def test_csv_ip_mapping_and_missing_ip_not_available(isolated_db):
    """Verify CSV IP variants are preserved and missing IPs report 'Not Available' instead of '0.0.0.0'."""
    from agents.monitoring_agent import NetworkMonitoringAgent

    agent = NetworkMonitoringAgent()
    csv_with_ips = b"Source_IP,Destination_IP,Destination Port,Protocol\n203.0.113.55,10.0.0.88,443,TCP\n"
    parsed_with_ips = agent.ingest_csv_bytes(csv_with_ips, max_rows=10)
    assert parsed_with_ips[0]["source_ip"] == "203.0.113.55"
    assert parsed_with_ips[0]["destination_ip"] == "10.0.0.88"

    csv_without_ips = b"Destination Port,Flow Duration,Total Fwd Packets\n53,1200,2\n"
    parsed_without_ips = agent.ingest_csv_bytes(csv_without_ips, max_rows=10)
    assert parsed_without_ips[0]["source_ip"] == "Not Available"
    assert parsed_without_ips[0]["destination_ip"] == "Not Available"
