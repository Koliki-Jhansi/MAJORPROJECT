"""Automated tests for Phase 2 database models, health endpoints, and JWT authentication."""

from datetime import datetime, timedelta, timezone
import logging
import sys
from pathlib import Path

from fastapi.testclient import TestClient
import jwt
import pytest
from sqlalchemy import create_engine, inspect
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from database.connection import Base, get_db  # noqa: E402
from database.models import (  # noqa: E402
    AgentExecutionLog,
    DetectionResult,
    Feedback,
    Incident,
    Investigation,
    ModelTrainingHistory,
    NetworkEvent,
    ResponseAction,
    RiskAssessment,
    User,
)
from main import app  # noqa: E402


@pytest.fixture()
def test_db_session():
    """Provide an isolated in-memory SQLite database session for testing ORM and APIs."""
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
        test_engine.dispose()


def test_all_ten_tables_and_relationships_created(test_db_session):
    """Verify all 10 required tables exist and relational records persist cleanly."""
    db, test_engine = test_db_session
    inspector = inspect(test_engine)
    table_names = set(inspector.get_table_names())

    expected_tables = {
        "users",
        "network_events",
        "detection_results",
        "investigations",
        "risk_assessments",
        "incidents",
        "response_actions",
        "agent_execution_logs",
        "feedback",
        "model_training_history",
    }
    assert expected_tables.issubset(table_names)

    user = User(
        username="soc_admin",
        email="admin@example.edu",
        full_name="SOC Admin",
        hashed_password="hashed-value",
        role="admin",
    )
    db.add(user)
    db.flush()

    event = NetworkEvent(
        event_uid="evt-test-001",
        source_type="csv",
        source_ip="192.168.1.50",
        destination_ip="10.0.0.10",
        source_port=54321,
        destination_port=80,
        protocol="TCP",
        raw_features={"Flow Duration": 1200.0},
    )
    db.add(event)
    db.flush()

    detection = DetectionResult(
        event_id=event.id,
        model_name="RandomForestClassifier",
        is_malicious=True,
        predicted_label="DDoS",
        attack_category="DDoS",
        confidence=0.96,
        class_probabilities={"BENIGN": 0.04, "DDoS": 0.96},
        inference_time_ms=2.5,
    )
    db.add(detection)
    db.flush()

    investigation = Investigation(
        event_id=event.id,
        detection_id=detection.id,
        source_ip=event.source_ip,
        destination_ip=event.destination_ip,
        repeated_pattern_count=3,
        evidence={"flow_duration": 1200.0},
        mitre_tactics=["Impact"],
        mitre_techniques=[{"id": "T1498", "name": "Network Denial of Service"}],
        unavailable_data=["external_threat_intel"],
        summary="High-rate traffic pattern consistent with DDoS.",
    )
    db.add(investigation)
    db.flush()

    risk = RiskAssessment(
        detection_id=detection.id,
        investigation_id=investigation.id,
        risk_score=88.5,
        risk_level="Critical",
        score_breakdown={"confidence_component": 38.4},
        explanation="Critical risk due to high DDoS confidence and repeated events.",
    )
    db.add(risk)
    db.flush()

    incident = Incident(
        incident_uid="INC-0001",
        event_id=event.id,
        investigation_id=investigation.id,
        risk_assessment_id=risk.id,
        title="Detected DDoS from 192.168.1.50",
        attack_category="DDoS",
        severity="Critical",
        status="pending_approval",
        summary="Pending human approval for simulated IP block.",
        report_json={"risk_score": 88.5},
    )
    db.add(incident)
    db.flush()

    action = ResponseAction(
        incident_id=incident.id,
        action_type="simulate_block_ip",
        target_ip=event.source_ip,
        policy_allowed=True,
        policy_reason="Allowed in simulation mode with analyst approval.",
        simulation_mode=True,
        requires_approval=True,
        approval_status="pending",
        execution_status="pending",
    )
    log = AgentExecutionLog(
        workflow_run_id="run-001",
        event_id=event.id,
        agent_name="DetectionAgent",
        status="completed",
        duration_ms=4.2,
    )
    fb = Feedback(
        incident_id=incident.id,
        user_id=user.id,
        verdict="true_positive",
        notes="Confirmed test sample.",
    )
    history = ModelTrainingHistory(
        model_name="cicids2017_rf_v1",
        algorithm="random_forest",
        dataset_name="CICIDS2017",
        dataset_rows=1000,
        feature_count=20,
        accuracy=0.95,
        precision_score=0.94,
        recall_score=0.93,
        f1_score=0.935,
        false_positive_rate=0.02,
        confusion_matrix=[[480, 10], [35, 475]],
        class_labels=["BENIGN", "DDoS"],
        artifact_path="trained_models/rf.joblib",
        is_active=True,
        trained_by_id=user.id,
    )
    db.add_all([action, log, fb, history])
    db.commit()

    assert len(incident.response_actions) == 1
    assert len(incident.feedback_entries) == 1
    assert event.detection_results[0].predicted_label == "DDoS"


def test_health_and_openapi_routes(test_db_session):
    """Verify health endpoints and registered routes in OpenAPI schema."""
    client = TestClient(app)

    root_resp = client.get("/")
    assert root_resp.status_code == 200
    root_data = root_resp.json()
    assert "status" in root_data
    assert "database" in root_data
    assert "auth (/api/auth)" in root_data["registered_routers"]

    health_resp = client.get("/health")
    assert health_resp.status_code == 200
    assert health_resp.json()["registered_routers"] == root_data["registered_routers"]

    openapi_resp = client.get("/openapi.json")
    assert openapi_resp.status_code == 200
    paths = openapi_resp.json()["paths"]
    assert "/" in paths
    assert "/health" in paths
    assert "/api/auth/register" in paths
    assert "/api/auth/login" in paths
    assert "/api/auth/me" in paths


def test_cors_allows_react_localhost_5173(test_db_session):
    """Verify CORS preflight allows the React frontend on localhost:5173."""
    client = TestClient(app)
    resp = client.options(
        "/health",
        headers={
            "Origin": "http://localhost:5173",
            "Access-Control-Request-Method": "GET",
        },
    )
    assert resp.status_code == 200
    assert resp.headers.get("access-control-allow-origin") == "http://localhost:5173"


def test_auth_register_login_and_me_flow(test_db_session):
    """Verify user registration, duplicate prevention, JWT login, and protected /me endpoint."""
    client = TestClient(app)

    reg_resp = client.post(
        "/api/auth/register",
        json={
            "username": "analyst1",
            "email": "analyst1@example.edu",
            "password": "StrongPassword123",
            "full_name": "Test Analyst",
            "role": "analyst",
        },
    )
    assert reg_resp.status_code == 201
    user_data = reg_resp.json()
    assert user_data["username"] == "analyst1"
    assert "hashed_password" not in user_data

    # Duplicate registration should return 409 Conflict
    dup_resp = client.post(
        "/api/auth/register",
        json={
            "username": "analyst1",
            "email": "analyst1@example.edu",
            "password": "StrongPassword123",
        },
    )
    assert dup_resp.status_code == 409

    # Wrong password returns 401
    bad_login = client.post(
        "/api/auth/login",
        json={"username_or_email": "analyst1", "password": "WrongPassword"},
    )
    assert bad_login.status_code == 401

    # Valid login returns JWT
    login_resp = client.post(
        "/api/auth/login",
        json={"username_or_email": "analyst1", "password": "StrongPassword123"},
    )
    assert login_resp.status_code == 200
    token = login_resp.json()["access_token"]
    assert token

    # Unauthenticated /me returns 401
    unauth_me = client.get("/api/auth/me")
    assert unauth_me.status_code == 401

    # Authenticated /me returns profile
    me_resp = client.get(
        "/api/auth/me",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert me_resp.status_code == 200
    assert me_resp.json()["email"] == "analyst1@example.edu"

    # Normalized bearer token with accidental quotes or duplicate Bearer prefix also succeeds
    quoted_me = client.get(
        "/api/auth/me",
        headers={"Authorization": f'Bearer "{token}"'},
    )
    assert quoted_me.status_code == 200
    dup_bearer_me = client.get(
        "/api/auth/me",
        headers={"Authorization": f"Bearer Bearer {token}"},
    )
    assert dup_bearer_me.status_code == 200


def test_jwt_expired_and_invalid_signature_rejected(test_db_session, caplog):
    """Verify expired tokens and wrong-signature tokens return 401 and log failure type."""
    from config import get_settings
    from services.auth_service import _get_jwt_secret

    client = TestClient(app)
    reg_resp = client.post(
        "/api/auth/register",
        json={
            "username": "jwt_tester",
            "email": "jwt_tester@example.edu",
            "password": "StrongPassword123",
        },
    )
    assert reg_resp.status_code == 201
    user_id = reg_resp.json()["id"]

    settings = get_settings()
    now = datetime.now(timezone.utc)
    expired_token = jwt.encode(
        {
            "sub": str(user_id),
            "iat": int((now - timedelta(minutes=10)).timestamp()),
            "exp": int((now - timedelta(minutes=5)).timestamp()),
        },
        _get_jwt_secret(),
        algorithm=settings.jwt_algorithm,
    )

    with caplog.at_level(logging.WARNING, logger="cybersecurity_soc.auth"):
        exp_resp = client.get(
            "/api/auth/me",
            headers={"Authorization": f"Bearer {expired_token}"},
        )
    assert exp_resp.status_code == 401
    assert exp_resp.json()["detail"] == "Invalid or expired authentication token."
    assert "ExpiredSignatureError" in caplog.text

    caplog.clear()
    bad_sig_token = jwt.encode(
        {
            "sub": str(user_id),
            "iat": int(now.timestamp()),
            "exp": int((now + timedelta(minutes=10)).timestamp()),
        },
        "completely-wrong-signing-key-for-test-only",
        algorithm=settings.jwt_algorithm,
    )
    with caplog.at_level(logging.WARNING, logger="cybersecurity_soc.auth"):
        sig_resp = client.get(
            "/api/auth/me",
            headers={"Authorization": f"Bearer {bad_sig_token}"},
        )
    assert sig_resp.status_code == 401
    assert sig_resp.json()["detail"] == "Invalid or expired authentication token."
    assert "InvalidSignatureError" in caplog.text


def test_missing_jwt_secret_raises_runtime_error(monkeypatch):
    """Verify _get_jwt_secret fails fast when JWT_SECRET_KEY is missing or placeholder."""
    from config import get_settings
    from services.auth_service import _get_jwt_secret

    settings = get_settings()
    monkeypatch.setattr(settings, "jwt_secret_key", "")
    with pytest.raises(RuntimeError, match="JWT_SECRET_KEY is not configured"):
        _get_jwt_secret()

    monkeypatch.setattr(settings, "jwt_secret_key", "CHANGE_ME_GENERATE_A_64_CHAR_RANDOM_HEX_STRING")
    with pytest.raises(RuntimeError, match="JWT_SECRET_KEY is not configured"):
        _get_jwt_secret()


def test_events_upload_sanitizes_nan_and_deduplicates_with_cors(test_db_session):
    """Verify CSV upload sanitizes NaN/Inf, deduplicates within batch, and preserves CORS headers."""
    client = TestClient(app)
    client.post(
        "/api/auth/register",
        json={
            "username": "uploader1",
            "email": "uploader1@example.edu",
            "password": "StrongPassword123",
            "role": "analyst",
        },
    )
    login_resp = client.post(
        "/api/auth/login",
        json={"username_or_email": "uploader1", "password": "StrongPassword123"},
    )
    token = login_resp.json()["access_token"]

    csv_content = (
        "Timestamp,Source IP,Destination IP,Destination Port,Protocol,Flow Bytes/s,Flow Packets/s\n"
        "2026-01-01T00:00:00Z,10.0.0.1,10.0.0.2,80,TCP,inf,nan\n"
        "2026-01-01T00:00:00Z,10.0.0.1,10.0.0.2,80,TCP,inf,nan\n"
    ).encode("utf-8")

    resp = client.post(
        "/api/events/upload?max_rows=50&run_workflow=false",
        headers={
            "Authorization": f"Bearer {token}",
            "Origin": "http://localhost:5173",
        },
        files={"file": ("sample.csv", csv_content, "text/csv")},
    )
    assert resp.status_code == 201
    assert resp.headers.get("access-control-allow-origin") == "http://localhost:5173"
    body = resp.json()
    assert body["parsed_records"] == 2
    assert body["inserted"] == 1
    assert body["duplicates_skipped"] == 1


def test_deterministic_uid_for_timestampless_csv_and_json(test_db_session):
    """Verify deterministic UIDs across re-uploads, intra-batch duplicates, distinct features, explicit timestamps, and JSON."""
    from agents.monitoring_agent import NetworkMonitoringAgent

    client = TestClient(app)
    client.post(
        "/api/auth/register",
        json={
            "username": "uploader2",
            "email": "uploader2@example.edu",
            "password": "StrongPassword123",
            "role": "analyst",
        },
    )
    token = client.post(
        "/api/auth/login",
        json={"username_or_email": "uploader2", "password": "StrongPassword123"},
    ).json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    # 1. Timestamp-less CSV with two identical rows and one distinct-feature row
    csv_payload = (
        "Destination Port,Flow Duration,Total Fwd Packets,Flow Bytes/s,Label\n"
        "443,1200,4,150.5,BENIGN\n"
        "443,1200,4,150.5,BENIGN\n"
        "80,2500,8,300.0,BENIGN\n"
    ).encode("utf-8")

    first = client.post(
        "/api/events/upload?max_rows=50&run_workflow=false",
        headers=headers,
        files={"file": ("cicids_sample.csv", csv_payload, "text/csv")},
    )
    assert first.status_code == 201
    first_data = first.json()
    assert first_data["parsed_records"] == 3
    assert first_data["inserted"] == 2
    assert first_data["duplicates_skipped"] == 1

    # 2. Re-uploading the exact same timestamp-less CSV skips all records
    second = client.post(
        "/api/events/upload?max_rows=50&run_workflow=false",
        headers=headers,
        files={"file": ("cicids_sample.csv", csv_payload, "text/csv")},
    )
    assert second.status_code == 201
    second_data = second.json()
    assert second_data["parsed_records"] == 3
    assert second_data["inserted"] == 0
    assert second_data["duplicates_skipped"] == 3

    # 3. Explicit timestamps preserve timestamp-based fingerprint differentiation
    agent = NetworkMonitoringAgent()
    ev_t1 = agent.validate_and_normalize(
        {
            "source_ip": "10.0.0.1",
            "destination_ip": "10.0.0.2",
            "destination_port": 443,
            "protocol": "TCP",
            "event_timestamp": "2026-01-01T00:00:00Z",
            "raw_features": {"Flow Duration": 100},
        },
        source_type="api",
    )
    ev_t2 = agent.validate_and_normalize(
        {
            "source_ip": "10.0.0.1",
            "destination_ip": "10.0.0.2",
            "destination_port": 443,
            "protocol": "TCP",
            "event_timestamp": "2026-01-01T00:01:00Z",
            "raw_features": {"Flow Duration": 100},
        },
        source_type="api",
    )
    assert ev_t1["event_uid"] != ev_t2["event_uid"]

    # 4. JSON (Suricata EVE) upload deduplication on re-upload
    json_payload = (
        '[{"timestamp": "2026-02-01T10:00:00Z", "src_ip": "192.168.1.10", "dest_ip": "192.168.1.20", "dest_port": 22, "proto": "TCP", "event_type": "alert"},'
        ' {"src_ip": "192.168.1.11", "dest_ip": "192.168.1.20", "dest_port": 80, "proto": "TCP", "event_type": "flow"}]'
    ).encode("utf-8")
    j1 = client.post(
        "/api/events/upload?max_rows=50&run_workflow=false",
        headers=headers,
        files={"file": ("eve.json", json_payload, "application/json")},
    )
    assert j1.status_code == 201
    assert j1.json()["inserted"] == 2

    j2 = client.post(
        "/api/events/upload?max_rows=50&run_workflow=false",
        headers=headers,
        files={"file": ("eve.json", json_payload, "application/json")},
    )
    assert j2.status_code == 201
    assert j2.json()["inserted"] == 0
    assert j2.json()["duplicates_skipped"] == 2


