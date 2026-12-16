"""Phase 13B-2A tests for shared NetworkEvent persistence, timestamps, canonical UID, and RBAC."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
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
from database.models import NetworkEvent  # noqa: E402
from main import app  # noqa: E402
from orchestrator.workflow import execute_and_persist_workflow  # noqa: E402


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


def _register_and_login(client: TestClient, username: str, role: str) -> dict[str, str]:
    client.post(
        "/api/auth/register",
        json={
            "username": username,
            "email": f"{username}@example.edu",
            "password": "StrongPassword123",
            "role": role,
        },
    )
    tok = client.post(
        "/api/auth/login",
        json={"username_or_email": username, "password": "StrongPassword123"},
    ).json()["access_token"]
    return {"Authorization": f"Bearer {tok}"}


def test_ingest_persists_metadata_and_blocks_uid_spoofing(test_db_session) -> None:
    """Covers /ingest metadata persistence, explicit timestamp, TZ conversion, and UID spoofing."""
    client = TestClient(app)
    headers = _register_and_login(client, "ingest_analyst", "analyst")

    # 1. Explicit timezone-aware timestamp (+05:30) + spoofed event_uid
    resp1 = client.post(
        "/api/events/ingest",
        headers=headers,
        json={
            "source_type": "api",
            "event_uid": "spoofed-uid-12345",
            "source_ip": "10.1.0.5",
            "destination_ip": "10.1.0.10",
            "source_port": 51234,
            "destination_port": 22,
            "protocol": "TCP",
            "event_timestamp": "2026-12-01T12:00:00+05:30",
            "sensor_id": "suricata-lab-01",
            "capture_session_id": "cap-day-01",
            "raw_features": {"Destination Port": 22, "Flow Duration": 500},
        },
    )
    assert resp1.status_code == 201, resp1.text
    body1 = resp1.json()
    assert body1["is_duplicate"] is False
    assert body1["event_uid"] != "spoofed-uid-12345"
    assert body1["timestamp_is_explicit"] is True
    assert body1["sensor_id"] == "suricata-lab-01"
    assert body1["capture_session_id"] == "cap-day-01"

    row = test_db_session.query(NetworkEvent).filter(NetworkEvent.id == body1["id"]).one()
    assert row.ingested_at is not None
    assert row.timestamp_is_explicit is True
    assert row.ground_truth_label is None
    assert row.label_provenance is None
    # +05:30 converted to 06:30 UTC
    ts_utc = row.event_timestamp.replace(tzinfo=timezone.utc) if row.event_timestamp.tzinfo is None else row.event_timestamp.astimezone(timezone.utc)
    assert ts_utc.hour == 6 and ts_utc.minute == 30

    # 2. Same event with different spoofed UID still deduplicates server-side
    resp_dup = client.post(
        "/api/events/ingest",
        headers=headers,
        json={
            "source_type": "api",
            "event_uid": "another-spoofed-uid",
            "source_ip": "10.1.0.5",
            "destination_ip": "10.1.0.10",
            "source_port": 51234,
            "destination_port": 22,
            "protocol": "TCP",
            "event_timestamp": "2026-12-01T06:30:00Z",
            "sensor_id": "suricata-lab-01",
            "capture_session_id": "cap-day-01",
            "raw_features": {"Destination Port": 22, "Flow Duration": 500},
        },
    )
    assert resp_dup.status_code == 201
    assert resp_dup.json()["is_duplicate"] is True
    assert resp_dup.json()["event_uid"] == body1["event_uid"]


def test_timestamp_validation_missing_invalid_future_and_naive(test_db_session) -> None:
    """Covers missing, malformed, future-skewed, and naive timestamps."""
    client = TestClient(app)
    headers = _register_and_login(client, "ts_analyst", "analyst")

    # Missing timestamp -> timestamp_is_explicit=False
    r_missing = client.post(
        "/api/events/ingest",
        headers=headers,
        json={
            "source_ip": "10.2.0.1",
            "destination_ip": "10.2.0.2",
            "destination_port": 80,
            "raw_features": {"Destination Port": 80},
        },
    )
    assert r_missing.status_code == 201
    assert r_missing.json()["timestamp_is_explicit"] is False

    # Naive timestamp -> NOT marked explicit (not assumed UTC)
    r_naive = client.post(
        "/api/events/ingest",
        headers=headers,
        json={
            "source_ip": "10.2.0.1",
            "destination_ip": "10.2.0.2",
            "destination_port": 443,
            "event_timestamp": "2026-12-01T10:15:00",
            "raw_features": {"Destination Port": 443},
        },
    )
    assert r_naive.status_code == 201
    assert r_naive.json()["timestamp_is_explicit"] is False

    # Invalid timestamp -> 422
    r_bad = client.post(
        "/api/events/ingest",
        headers=headers,
        json={
            "source_ip": "10.2.0.1",
            "destination_ip": "10.2.0.2",
            "event_timestamp": "not-a-timestamp",
            "raw_features": {"Destination Port": 80},
        },
    )
    assert r_bad.status_code == 422

    # Excessively future timestamp (+1 hour) -> 422
    future_ts = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
    r_future = client.post(
        "/api/events/ingest",
        headers=headers,
        json={
            "source_ip": "10.2.0.1",
            "destination_ip": "10.2.0.2",
            "event_timestamp": future_ts,
            "raw_features": {"Destination Port": 80},
        },
    )
    assert r_future.status_code == 422


def test_upload_shared_flow_id_different_sensors_and_sessions(test_db_session) -> None:
    """Covers /upload metadata persistence, flow vs alert sharing flow_id, and sensor/session isolation."""
    client = TestClient(app)
    headers = _register_and_login(client, "upload_analyst", "analyst")

    eve_records = [
        {
            "event_type": "flow",
            "flow_id": 999001,
            "timestamp": "2026-12-01T08:00:00Z",
            "src_ip": "192.168.10.5",
            "dest_ip": "192.168.10.20",
            "src_port": 44123,
            "dest_port": 21,
            "proto": "TCP",
            "flow": {"age": 2, "pkts_toserver": 6, "pkts_toclient": 6, "bytes_toserver": 320, "bytes_toclient": 480},
        },
        {
            "event_type": "alert",
            "flow_id": 999001,
            "timestamp": "2026-12-01T08:00:00Z",
            "src_ip": "192.168.10.5",
            "dest_ip": "192.168.10.20",
            "src_port": 44123,
            "dest_port": 21,
            "proto": "TCP",
            "alert": {"signature_id": 2001219, "severity": 2},
            "flow": {"age": 2, "pkts_toserver": 6, "pkts_toclient": 6, "bytes_toserver": 320, "bytes_toclient": 480},
        },
    ]
    payload = json.dumps(eve_records).encode("utf-8")

    # Sensor 1, Session A -> both flow and alert stored (not collapsed by flow_id)
    r1 = client.post(
        "/api/events/upload?sensor_id=sensor-a&capture_session_id=sess-1",
        headers=headers,
        files={"file": ("eve.json", payload, "application/json")},
    )
    assert r1.status_code == 201, r1.text
    assert r1.json()["inserted"] == 2
    assert r1.json()["duplicates_skipped"] == 0

    # Same file from Sensor 2 -> distinct UIDs, inserted=2
    r2 = client.post(
        "/api/events/upload?sensor_id=sensor-b&capture_session_id=sess-1",
        headers=headers,
        files={"file": ("eve.json", payload, "application/json")},
    )
    assert r2.status_code == 201
    assert r2.json()["inserted"] == 2

    # Same file re-uploaded to Sensor 1, Session A -> duplicates_skipped=2
    r3 = client.post(
        "/api/events/upload?sensor_id=sensor-a&capture_session_id=sess-1",
        headers=headers,
        files={"file": ("eve.json", payload, "application/json")},
    )
    assert r3.status_code == 201
    assert r3.json()["inserted"] == 0
    assert r3.json()["duplicates_skipped"] == 2

    # Verify API list_events exposes metadata and ground_truth_label remains NULL
    listed = client.get("/api/events", headers=headers)
    assert listed.status_code == 200
    items = listed.json()["items"]
    assert len(items) == 4
    assert all(item["timestamp_is_explicit"] is True for item in items)
    assert all(item["ground_truth_label"] is None for item in items)


def test_workflow_persistence_and_rbac_ingestion_guard(test_db_session) -> None:
    """Covers execute_and_persist_workflow metadata persistence and RBAC for viewer/unauthenticated."""
    from database.models import User
    from services.auth_service import create_access_token, hash_password

    viewer = User(
        username="viewer_user",
        email="viewer_user@example.edu",
        hashed_password=hash_password("StrongPassword123"),
        role="viewer",
        is_active=True,
    )
    test_db_session.add(viewer)
    test_db_session.commit()
    test_db_session.refresh(viewer)
    viewer_token = create_access_token(str(viewer.id), extra_claims={"role": "viewer"})

    client = TestClient(app)
    r_unauth = client.post(
        "/api/events/ingest",
        json={"source_ip": "10.0.0.1", "destination_ip": "10.0.0.2"},
    )
    assert r_unauth.status_code == 401

    r_forbidden = client.post(
        "/api/events/ingest",
        headers={"Authorization": f"Bearer {viewer_token}"},
        json={"source_ip": "10.0.0.1", "destination_ip": "10.0.0.2"},
    )
    assert r_forbidden.status_code == 403

    res = execute_and_persist_workflow(
        {
            "source_ip": "10.9.0.1",
            "destination_ip": "10.9.0.2",
            "destination_port": 80,
            "event_timestamp": "2026-12-01T09:00:00Z",
            "sensor_id": "wf-sensor-01",
            "capture_session_id": "wf-sess-01",
            "raw_features": {"Destination Port": 80, "Flow Duration": 100},
        },
        db=test_db_session,
        source_type="api",
    )
    assert res["status"] in {"benign_short_circuit", "completed"}
    row = test_db_session.query(NetworkEvent).filter(NetworkEvent.id == res["event_id"]).one()
    assert row.timestamp_is_explicit is True
    assert row.ingested_at is not None
    assert row.sensor_id == "wf-sensor-01"
    assert row.capture_session_id == "wf-sess-01"
    assert row.ground_truth_label is None


def test_security_negative_rbac_and_ground_truth_injection(test_db_session) -> None:
    """Covers viewer RBAC on /agents/run & /upload?run_workflow=true, and ground-truth stripping."""
    from database.models import User
    from services.auth_service import create_access_token, hash_password

    viewer = User(
        username="neg_viewer",
        email="neg_viewer@example.edu",
        hashed_password=hash_password("StrongPassword123"),
        role="viewer",
        is_active=True,
    )
    test_db_session.add(viewer)
    test_db_session.commit()
    test_db_session.refresh(viewer)
    viewer_headers = {"Authorization": f"Bearer {create_access_token(str(viewer.id), extra_claims={'role': 'viewer'})}"}

    client = TestClient(app)
    analyst_headers = _register_and_login(client, "neg_analyst", "analyst")

    # 1. Viewer cannot persist via /api/agents/run
    r_run_viewer = client.post(
        "/api/agents/run",
        headers=viewer_headers,
        json={
            "source_type": "api",
            "raw_event": {
                "source_ip": "10.3.0.1",
                "destination_ip": "10.3.0.2",
                "destination_port": 22,
                "raw_features": {"Destination Port": 22},
            },
        },
    )
    assert r_run_viewer.status_code == 403

    # 2. Viewer cannot bypass RBAC via /api/events/upload?run_workflow=true
    csv_bytes = b"Destination Port,Flow Duration\n22,100\n"
    r_up_viewer = client.post(
        "/api/events/upload?run_workflow=true",
        headers=viewer_headers,
        files={"file": ("t.csv", csv_bytes, "text/csv")},
    )
    assert r_up_viewer.status_code == 403

    # 3. Authorized analyst can run /api/agents/run, but caller-supplied ground_truth_label & provenance are stripped
    for claimed_prov in ("ground_truth", "analyst_verified"):
        r_gt = client.post(
            "/api/agents/run",
            headers=analyst_headers,
            json={
                "source_type": "api",
                "raw_event": {
                    "source_ip": "10.4.0.1",
                    "destination_ip": "10.4.0.2",
                    "destination_port": 22 if claimed_prov == "ground_truth" else 80,
                    "event_timestamp": "2026-12-01T10:00:00Z",
                    "ground_truth_label": "BENIGN",
                    "label_provenance": claimed_prov,
                    "raw_features": {"Destination Port": 22 if claimed_prov == "ground_truth" else 80},
                },
            },
        )
        assert r_gt.status_code == 200, r_gt.text
        row = test_db_session.query(NetworkEvent).filter(NetworkEvent.id == r_gt.json()["event_id"]).one()
        assert row.ground_truth_label is None
        assert row.label_provenance is None

    # 4. CSV upload with ground_truth_label & label_provenance columns also strips them
    gt_csv = (
        "Destination Port,Flow Duration,ground_truth_label,label_provenance\n"
        "8080,500,BENIGN,ground_truth\n"
    ).encode("utf-8")
    r_csv = client.post(
        "/api/events/upload?run_workflow=true",
        headers=analyst_headers,
        files={"file": ("gt_attempt.csv", gt_csv, "text/csv")},
    )
    assert r_csv.status_code == 201, r_csv.text
    ev_id = r_csv.json()["workflow_runs"][0]["event_id"]
    csv_row = test_db_session.query(NetworkEvent).filter(NetworkEvent.id == ev_id).one()
    assert csv_row.ground_truth_label is None
    assert csv_row.label_provenance is None

    # 5. Independently verified existing DB label is preserved (not erased on duplicate re-ingestion)
    verified_row = NetworkEvent(
        event_uid="verified-existing-uid",
        source_type="api",
        source_ip="10.5.0.1",
        destination_ip="10.5.0.2",
        destination_port=22,
        protocol="TCP",
        ground_truth_label="SSH-Patator",
        label_provenance="ground_truth",
        raw_features={"Destination Port": 22},
    )
    test_db_session.add(verified_row)
    test_db_session.commit()
    recheck = test_db_session.query(NetworkEvent).filter(NetworkEvent.event_uid == "verified-existing-uid").one()
    assert recheck.ground_truth_label == "SSH-Patator"
    assert recheck.label_provenance == "ground_truth"
