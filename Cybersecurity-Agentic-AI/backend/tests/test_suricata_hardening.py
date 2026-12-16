"""Phase 13B-2B tests for hardened Suricata EVE JSON/NDJSON ingestion."""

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
from database.models import NetworkEvent, User  # noqa: E402
from main import app  # noqa: E402
from services.auth_service import create_access_token, hash_password  # noqa: E402
from services.suricata_service import MAX_NDJSON_LINE_BYTES, parse_suricata_upload_text  # noqa: E402


@pytest.fixture()
def test_db_session():
    """Isolated in-memory SQLite session."""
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


def _auth_headers(client: TestClient, username: str = "suri_analyst", role: str = "analyst") -> dict[str, str]:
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


def test_suricata_ndjson_malformed_empty_invalid_and_unsupported_isolation(test_db_session) -> None:
    """Covers valid NDJSON, single/multiple malformed lines, empty lines, invalid structures, and unsupported types."""
    client = TestClient(app)
    headers = _auth_headers(client, "suri_ndjson")

    lines = [
        "",  # empty line
        json.dumps({
            "event_type": "flow",
            "flow_id": 1001,
            "timestamp": "2026-12-01T08:00:00+05:30",
            "src_ip": "10.0.0.5",
            "dest_ip": "10.0.0.10",
            "src_port": 44001,
            "dest_port": 22,
            "proto": "TCP",
            "flow": {"age": 3, "pkts_toserver": 5, "pkts_toclient": 4, "bytes_toserver": 200, "bytes_toclient": 300},
        }),
        "{not valid json",  # malformed JSON 1
        "   ",  # whitespace-only line
        json.dumps({"event_type": "stats", "src_ip": "10.0.0.5", "dest_ip": "10.0.0.10"}),  # unsupported event_type
        json.dumps({"event_type": "flow", "src_ip": "not-an-ip", "dest_ip": "10.0.0.10"}),  # structurally invalid IP
        "{another broken line",  # malformed JSON 2
        json.dumps({
            "event_type": "alert",
            "flow_id": 1001,
            "timestamp": "2026-12-01T02:30:00Z",
            "src_ip": "10.0.0.5",
            "dest_ip": "10.0.0.10",
            "src_port": 44001,
            "dest_port": 22,
            "proto": "TCP",
            "alert": {"signature_id": 2001219, "severity": 2},
        }),
    ]
    ndjson_bytes = "\n".join(lines).encode("utf-8")
    resp = client.post(
        "/api/events/upload?sensor_id=suri-01&capture_session_id=cap-1",
        headers=headers,
        files={"file": ("eve.json", ndjson_bytes, "application/json")},
    )
    assert resp.status_code == 201, resp.text
    body = resp.json()
    assert body["parsed_records"] == 2
    assert body["inserted"] == 2
    assert body["empty_lines_skipped"] == 2
    assert body["malformed_json_count"] == 2
    assert body["unsupported_event_type_count"] == 1
    assert body["structurally_invalid_count"] == 1
    assert len(body["record_errors"]) == 4

    rows = test_db_session.query(NetworkEvent).all()
    assert len(rows) == 2
    assert all(r.timestamp_is_explicit is True for r in rows)
    assert all(r.sensor_id == "suri-01" and r.capture_session_id == "cap-1" for r in rows)
    assert all(r.ground_truth_label is None for r in rows)
    alert_row = [r for r in rows if (r.raw_payload or {}).get("event_type") == "alert"][0]
    assert alert_row.label_provenance == "ids_alert"


def test_suricata_sessions_sensors_repeated_events_and_uid_spoofing(test_db_session) -> None:
    """Covers different sensors, different capture sessions, reprocessing, legitimate repeated events, and UID spoofing."""
    client = TestClient(app)
    headers = _auth_headers(client, "suri_ident")

    # Two legitimate repeated events at different timestamps + spoofed event_uid + ground_truth_label attempt
    events = [
        {
            "event_type": "flow",
            "event_uid": "spoofed-1",
            "flow_id": 555,
            "timestamp": "2026-12-01T10:00:00Z",
            "src_ip": "10.1.1.5",
            "dest_ip": "10.1.1.20",
            "src_port": 50001,
            "dest_port": 21,
            "proto": "TCP",
            "ground_truth_label": "BENIGN",
            "label_provenance": "ground_truth",
        },
        {
            "event_type": "flow",
            "event_uid": "spoofed-1",
            "flow_id": 555,
            "timestamp": "2026-12-01T10:00:01Z",
            "src_ip": "10.1.1.5",
            "dest_ip": "10.1.1.20",
            "src_port": 50001,
            "dest_port": 21,
            "proto": "TCP",
        },
    ]
    payload = "\n".join(json.dumps(e) for e in events).encode("utf-8")

    # Sensor A, Session 1
    r1 = client.post(
        "/api/events/upload?sensor_id=sensor-a&capture_session_id=sess-1",
        headers=headers,
        files={"file": ("eve.json", payload, "application/json")},
    )
    assert r1.status_code == 201
    assert r1.json()["inserted"] == 2

    # Reprocessing same capture session -> idempotent duplicate skip
    r1_re = client.post(
        "/api/events/upload?sensor_id=sensor-a&capture_session_id=sess-1",
        headers=headers,
        files={"file": ("eve.json", payload, "application/json")},
    )
    assert r1_re.status_code == 201
    assert r1_re.json()["inserted"] == 0
    assert r1_re.json()["duplicates_skipped"] == 2

    # Different capture session -> isolated (inserted=2)
    r2 = client.post(
        "/api/events/upload?sensor_id=sensor-a&capture_session_id=sess-2",
        headers=headers,
        files={"file": ("eve.json", payload, "application/json")},
    )
    assert r2.status_code == 201
    assert r2.json()["inserted"] == 2

    # Different sensor -> isolated (inserted=2)
    r3 = client.post(
        "/api/events/upload?sensor_id=sensor-b&capture_session_id=sess-1",
        headers=headers,
        files={"file": ("eve.json", payload, "application/json")},
    )
    assert r3.status_code == 201
    assert r3.json()["inserted"] == 2

    rows = test_db_session.query(NetworkEvent).all()
    assert len(rows) == 6
    assert all(r.event_uid != "spoofed-1" for r in rows)
    assert all(r.ground_truth_label is None for r in rows)


def test_suricata_timestamps_rbac_and_size_limits(test_db_session) -> None:
    """Covers missing/naive/invalid/future timestamps, viewer RBAC, oversized upload, and line-length limit."""
    client = TestClient(app)
    headers = _auth_headers(client, "suri_ts")

    viewer = User(
        username="suri_viewer",
        email="suri_viewer@example.edu",
        hashed_password=hash_password("StrongPassword123"),
        role="viewer",
        is_active=True,
    )
    test_db_session.add(viewer)
    test_db_session.commit()
    test_db_session.refresh(viewer)
    viewer_headers = {"Authorization": f"Bearer {create_access_token(str(viewer.id), extra_claims={'role': 'viewer'})}"}

    # Viewer forbidden
    r_viewer = client.post(
        "/api/events/upload",
        headers=viewer_headers,
        files={"file": ("eve.json", b"{}", "application/json")},
    )
    assert r_viewer.status_code == 403

    future_ts = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
    ndjson = "\n".join([
        json.dumps({"event_type": "flow", "src_ip": "10.0.0.1", "dest_ip": "10.0.0.2"}),  # missing ts -> explicit=False
        json.dumps({"event_type": "flow", "src_ip": "10.0.0.3", "dest_ip": "10.0.0.4", "timestamp": "2026-12-01T10:00:00"}),  # naive -> explicit=False
        json.dumps({"event_type": "flow", "src_ip": "10.0.0.5", "dest_ip": "10.0.0.6", "timestamp": "bad-ts"}),  # invalid -> rejected
        json.dumps({"event_type": "flow", "src_ip": "10.0.0.7", "dest_ip": "10.0.0.8", "timestamp": future_ts}),  # future -> rejected
    ]).encode("utf-8")

    r_ts = client.post(
        "/api/events/upload",
        headers=headers,
        files={"file": ("eve.json", ndjson, "application/json")},
    )
    assert r_ts.status_code == 201, r_ts.text
    b = r_ts.json()
    assert b["parsed_records"] == 2
    assert b["inserted"] == 2
    assert b["timestamp_rejected_count"] == 2

    rows = test_db_session.query(NetworkEvent).all()
    assert len(rows) == 2
    assert all(r.timestamp_is_explicit is False for r in rows)

    # Line-length limit check
    long_line = json.dumps({"event_type": "flow", "src_ip": "10.0.0.1", "dest_ip": "10.0.0.2", "pad": "x" * (MAX_NDJSON_LINE_BYTES + 100)})
    rep = parse_suricata_upload_text(long_line)
    assert rep["line_length_exceeded_count"] == 1
    assert rep["parsed_valid_count"] == 0

    # Oversized upload check (> max_upload_size_mb)
    from config import get_settings
    oversized = b"x" * (get_settings().max_upload_size_mb * 1024 * 1024 + 10)
    r_big = client.post(
        "/api/events/upload",
        headers=headers,
        files={"file": ("big.json", oversized, "application/json")},
    )
    assert r_big.status_code == 413


def test_predict_feature_coverage_6_of_77_and_77_of_77() -> None:
    """Verify predict_event reports exact populated/imputed feature counts and low-coverage warning."""
    from ml.predict import load_trained_bundle, predict_event

    bundle = load_trained_bundle()
    feature_cols = list(bundle["feature_columns"])
    assert len(feature_cols) == 77

    # 1. Suricata-like 6/77 populated features (+ Suricata Severity ignored by 77-feature schema)
    suri_features = {
        "Destination Port": 22,
        "Flow Duration": 1200.0,
        "Total Fwd Packets": 6,
        "Total Backward Packets": 6,
        "Total Length of Fwd Packets": 320,
        "Total Length of Bwd Packets": 480,
        "Suricata Severity": 2,
    }
    res_low = predict_event(suri_features)
    assert res_low["total_feature_count"] == 77
    assert res_low["populated_feature_count"] == 6
    assert res_low["imputed_feature_count"] == 71
    assert res_low["feature_coverage_percentage"] == 7.79
    assert res_low["incomplete_feature_coverage"] is True
    assert res_low["low_feature_coverage"] is True
    assert res_low["feature_coverage_warning"] is not None
    assert "6/77" in res_low["feature_coverage_warning"]

    # 2. Full 77/77 populated features -> no warning
    full_features = {col: 1.0 for col in feature_cols}
    res_full = predict_event(full_features)
    assert res_full["total_feature_count"] == 77
    assert res_full["populated_feature_count"] == 77
    assert res_full["imputed_feature_count"] == 0
    assert res_full["feature_coverage_percentage"] == 100.0
    assert res_full["incomplete_feature_coverage"] is False
    assert res_full["low_feature_coverage"] is False
    assert res_full["feature_coverage_warning"] is None


def test_ndjson_exact_line_numbers_and_json_array_item_size_limit(test_db_session) -> None:
    """Verify exact original NDJSON line numbers for timestamp errors and JSON-array per-item size limit."""
    client = TestClient(app)
    headers = _auth_headers(client, "suri_lines")

    # Line 1: empty
    # Line 2: malformed JSON
    # Line 3: unsupported event_type
    # Line 4: valid flow
    # Line 5: valid JSON/IPs but invalid timestamp -> must report line_number=5
    ndjson = "\n".join([
        "",
        "{bad json",
        json.dumps({"event_type": "dns", "src_ip": "10.0.0.1", "dest_ip": "10.0.0.2"}),
        json.dumps({"event_type": "flow", "src_ip": "10.0.0.1", "dest_ip": "10.0.0.2", "timestamp": "2026-12-01T10:00:00Z"}),
        json.dumps({"event_type": "flow", "src_ip": "10.0.0.3", "dest_ip": "10.0.0.4", "timestamp": "not-a-ts"}),
    ]).encode("utf-8")

    r_nd = client.post(
        "/api/events/upload",
        headers=headers,
        files={"file": ("lines.json", ndjson, "application/json")},
    )
    assert r_nd.status_code == 201, r_nd.text
    b_nd = r_nd.json()
    assert b_nd["inserted"] == 1
    assert b_nd["timestamp_rejected_count"] == 1
    err_map = {e["category"]: e["line_number"] for e in b_nd["record_errors"]}
    assert err_map["malformed_json"] == 2
    assert err_map["unsupported_event_type"] == 3
    assert err_map["invalid_or_future_timestamp"] == 5

    # JSON array with one oversized item and one valid item
    arr_payload = json.dumps([
        {"event_type": "flow", "src_ip": "10.0.0.10", "dest_ip": "10.0.0.20", "pad": "SECRET_RAW_PAYLOAD_" + ("A" * (MAX_NDJSON_LINE_BYTES + 100))},
        {"event_type": "flow", "src_ip": "10.0.0.11", "dest_ip": "10.0.0.21", "timestamp": "2026-12-01T11:00:00Z"},
    ]).encode("utf-8")

    r_arr = client.post(
        "/api/events/upload",
        headers=headers,
        files={"file": ("arr.json", arr_payload, "application/json")},
    )
    assert r_arr.status_code == 201, r_arr.text
    b_arr = r_arr.json()
    assert b_arr["line_length_exceeded_count"] == 1
    assert b_arr["inserted"] == 1
    assert b_arr["record_errors"] == [{"line_number": 1, "category": "line_too_long"}]
    assert "SECRET_RAW_PAYLOAD" not in r_arr.text
