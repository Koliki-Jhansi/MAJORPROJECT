"""Phase 6: Realistic Security Telemetry Integration Validation (Suricata EVE JSON & Wazuh Alerts)."""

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

from agents.detection_agent import ThreatDetectionAgent  # noqa: E402
from database.connection import Base, get_db  # noqa: E402
from database.models import NetworkEvent  # noqa: E402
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


def test_phase6_suricata_realistic_eve_ingestion_dedup_and_ml_coverage(isolated_db):
    """Validate realistic Suricata EVE JSON alert & flow ingestion, malformed rejection, dedup, and 6/77 ML coverage."""
    db = isolated_db
    client = TestClient(app)
    analyst_headers = _auth_header(client, "p6_suri_analyst", "analyst")

    ts_valid = (datetime.now(timezone.utc) - timedelta(minutes=10)).isoformat()
    ts_future = (datetime.now(timezone.utc) + timedelta(hours=2)).isoformat()

    eve_lines = [
        # 1. Valid realistic Suricata alert
        json.dumps(
            {
                "timestamp": ts_valid,
                "event_type": "alert",
                "src_ip": "93.184.216.34",
                "dest_ip": "10.0.0.15",
                "src_port": 54321,
                "dest_port": 22,
                "proto": "tcp",
                "alert": {
                    "action": "allowed",
                    "gid": 1,
                    "signature_id": 2001219,
                    "rev": 20,
                    "signature": "ET SCAN Potential SSH Scan",
                    "severity": 2,
                },
                "flow": {"age": 12, "pkts_toserver": 15, "pkts_toclient": 10, "bytes_toserver": 1800, "bytes_toclient": 1200},
            }
        ),
        # 2. Valid realistic Suricata flow
        json.dumps(
            {
                "timestamp": ts_valid,
                "event_type": "flow",
                "src_ip": "192.168.1.50",
                "dest_ip": "93.184.216.34",
                "src_port": 49152,
                "dest_port": 443,
                "proto": "TCP",
                "flow": {"age": 45, "pkts_toserver": 8, "pkts_toclient": 9, "bytes_toserver": 950, "bytes_toclient": 3400},
            }
        ),
        # 3. Unsupported event_type (dns)
        json.dumps({"timestamp": ts_valid, "event_type": "dns", "src_ip": "10.0.0.5", "dest_ip": "8.8.8.8"}),
        # 4. Invalid IP address
        json.dumps({"timestamp": ts_valid, "event_type": "alert", "src_ip": "999.999.1.1", "dest_ip": "10.0.0.5"}),
        # 5. Invalid port (>65535)
        json.dumps({"timestamp": ts_valid, "event_type": "alert", "src_ip": "93.184.216.34", "dest_ip": "10.0.0.5", "dest_port": 70000}),
        # 6. Future-dated timestamp
        json.dumps({"timestamp": ts_future, "event_type": "alert", "src_ip": "93.184.216.34", "dest_ip": "10.0.0.5", "dest_port": 80}),
        # 7. Malformed JSON line
        "{MALFORMED_EVE_LINE",
    ]
    ndjson_bytes = ("\n".join(eve_lines)).encode("utf-8")

    resp = client.post(
        "/api/events/upload?sensor_id=suricata-lab-01&capture_session_id=sess-p6-suri",
        headers=analyst_headers,
        files={"file": ("realistic_eve.json", ndjson_bytes, "application/json")},
    )
    assert resp.status_code == 201, resp.text
    body = resp.json()
    assert body["inserted"] == 2
    assert body["duplicates_skipped"] == 0
    assert body["unsupported_event_type_count"] == 1
    assert body["structurally_invalid_count"] == 2
    assert body["timestamp_rejected_count"] == 1
    assert body["malformed_json_count"] == 1

    # Duplicate upload is idempotent
    dup_resp = client.post(
        "/api/events/upload?sensor_id=suricata-lab-01&capture_session_id=sess-p6-suri",
        headers=analyst_headers,
        files={"file": ("realistic_eve.json", ndjson_bytes, "application/json")},
    )
    assert dup_resp.status_code == 201
    assert dup_resp.json()["inserted"] == 0
    assert dup_resp.json()["duplicates_skipped"] == 2

    rows = db.query(NetworkEvent).filter(NetworkEvent.source_type == "suricata").order_by(NetworkEvent.id.asc()).all()
    assert len(rows) == 2
    alert_ev, flow_ev = rows[0], rows[1]
    assert alert_ev.label_provenance == "ids_alert"
    assert alert_ev.ground_truth_label is None
    assert alert_ev.sensor_id == "suricata-lab-01"
    assert alert_ev.capture_session_id == "sess-p6-suri"
    assert flow_ev.label_provenance is None

    # Validate ML feature mapping & low_feature_coverage warning using frozen active_model.joblib
    det = ThreatDetectionAgent().run(
        {
            "source_type": "suricata",
            "source_ip": alert_ev.source_ip,
            "destination_ip": alert_ev.destination_ip,
            "raw_features": alert_ev.raw_features,
        }
    )
    assert det["total_feature_count"] == 77
    assert det["populated_feature_count"] == 6
    assert det["imputed_feature_count"] == 71
    assert det["low_feature_coverage"] is True
    assert det["feature_coverage_warning"]


def test_phase6_wazuh_realistic_alerts_ingestion_agent_isolation_and_ml_coverage(isolated_db):
    """Validate realistic Wazuh NDJSON ingestion, agent isolation, malformed handling, and 1/77 vs 0/77 ML coverage."""
    db = isolated_db
    client = TestClient(app)
    analyst_headers = _auth_header(client, "p6_wz_analyst", "analyst")

    ts_valid = (datetime.now(timezone.utc) - timedelta(minutes=15)).strftime("%Y-%m-%dT%H:%M:%SZ")
    ts_future = (datetime.now(timezone.utc) + timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")

    wazuh_lines = [
        # 1. Valid network SSH brute-force alert (agent 001)
        json.dumps(
            {
                "id": "1733740001.100",
                "@timestamp": ts_valid,
                "agent": {"id": "001", "name": "linux-edge-01", "ip": "10.0.0.12"},
                "rule": {"id": "5710", "level": 10, "description": "sshd: Attempt to login using a non-existent user", "mitre": {"id": ["T1110"]}},
                "data": {"srcip": "93.184.216.77", "dstip": "10.0.0.12", "srcport": "55120", "dstport": "22", "protocol": "tcp"},
            }
        ),
        # 2. Same alert metadata from a DIFFERENT agent (002) -> must NOT collapse into duplicate
        json.dumps(
            {
                "id": "1733740001.100",
                "@timestamp": ts_valid,
                "agent": {"id": "002", "name": "linux-edge-02", "ip": "10.0.0.13"},
                "rule": {"id": "5710", "level": 10, "description": "sshd: Attempt to login using a non-existent user"},
                "data": {"srcip": "93.184.216.77", "dstip": "10.0.0.13", "srcport": "55120", "dstport": "22", "protocol": "tcp"},
            }
        ),
        # 3. Valid host-only Wazuh alert missing srcip & dstport -> safely defaults without fabricating flow features
        json.dumps(
            {
                "id": "1733740002.200",
                "@timestamp": ts_valid,
                "agent": {"id": "003", "name": "db-host-01", "ip": "10.0.0.20"},
                "rule": {"id": "550", "level": 7, "description": "Integrity checksum changed"},
                "data": {},
            }
        ),
        # 4. Invalid IP in data.srcip
        json.dumps({"id": "wz-bad-ip", "@timestamp": ts_valid, "rule": {"id": "1"}, "data": {"srcip": "not.an.ip"}}),
        # 5. Future timestamp
        json.dumps({"id": "wz-future", "@timestamp": ts_future, "rule": {"id": "1"}, "data": {"srcip": "93.184.216.77"}}),
        # 6. Malformed JSON
        "{BROKEN_WAZUH_JSON",
    ]
    ndjson_bytes = ("\n".join(wazuh_lines)).encode("utf-8")

    resp = client.post(
        "/api/events/wazuh/upload?sensor_id=wazuh-lab-01&capture_session_id=sess-p6-wz",
        headers=analyst_headers,
        files={"file": ("realistic_wazuh.ndjson", ndjson_bytes, "application/json")},
    )
    assert resp.status_code == 201, resp.text
    body = resp.json()
    assert body["inserted"] == 3
    assert body["duplicates_skipped"] == 0
    assert body["structurally_invalid_count"] == 1
    assert body["timestamp_rejected_count"] == 1
    assert body["malformed_json_count"] == 1

    # Duplicate upload skipped cleanly
    dup_resp = client.post(
        "/api/events/wazuh/upload?sensor_id=wazuh-lab-01&capture_session_id=sess-p6-wz",
        headers=analyst_headers,
        files={"file": ("realistic_wazuh.ndjson", ndjson_bytes, "application/json")},
    )
    assert dup_resp.status_code == 201
    assert dup_resp.json()["inserted"] == 0
    assert dup_resp.json()["duplicates_skipped"] == 3

    wz_rows = db.query(NetworkEvent).filter(NetworkEvent.source_type == "wazuh").order_by(NetworkEvent.id.asc()).all()
    assert len(wz_rows) == 3
    assert wz_rows[0].event_uid != wz_rows[1].event_uid  # agent 001 vs 002 isolated
    assert wz_rows[0].label_provenance == "ids_alert"
    assert wz_rows[0].ground_truth_label is None
    assert wz_rows[2].source_ip == "0.0.0.0"
    assert wz_rows[2].destination_port is None

    # ML feature coverage: 1/77 when dstport present, 0/77 when absent
    det_ssh = ThreatDetectionAgent().run({"source_type": "wazuh", "raw_features": wz_rows[0].raw_features})
    assert det_ssh["populated_feature_count"] == 1
    assert det_ssh["imputed_feature_count"] == 76
    assert det_ssh["low_feature_coverage"] is True
    assert det_ssh["feature_coverage_warning"]

    det_host = ThreatDetectionAgent().run({"source_type": "wazuh", "raw_features": wz_rows[2].raw_features})
    assert det_host["populated_feature_count"] == 0
    assert det_host["imputed_feature_count"] == 77
    assert det_host["low_feature_coverage"] is True
