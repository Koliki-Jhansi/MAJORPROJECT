"""Phase 13C-2 tests for hardened Wazuh Indexer retrieval and offline JSON/NDJSON ingestion."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import sys
from pathlib import Path
from unittest.mock import MagicMock

from fastapi.testclient import TestClient
import pytest
import requests
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from database.connection import Base, get_db  # noqa: E402
from database.models import NetworkEvent, User  # noqa: E402
from main import app  # noqa: E402
from ml.predict import predict_event  # noqa: E402
from services.auth_service import create_access_token, hash_password  # noqa: E402
from services.wazuh_service import (  # noqa: E402
    WazuhClientError,
    fetch_wazuh_alerts,
    get_wazuh_indexer_config,
)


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


def _auth_headers(client: TestClient, username: str = "wazuh_analyst", role: str = "analyst") -> dict[str, str]:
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


def test_wazuh_indexer_tls_defaults_pagination_and_duplicate_page_guard(monkeypatch) -> None:
    """Verify TLS verify=True default, CA bundle, /_search endpoint, search_after pagination, and dup-page stop."""
    monkeypatch.setenv("WAZUH_ENABLED", "true")
    monkeypatch.setenv("WAZUH_INDEXER_URL", "https://wazuh-indexer.local:9200")
    monkeypatch.setenv("WAZUH_API_USER", "svc_soc")
    monkeypatch.setenv("WAZUH_API_PASSWORD", "SuperSecretWazuhPwd")
    monkeypatch.delenv("WAZUH_VERIFY_SSL", raising=False)
    monkeypatch.delenv("WAZUH_CA_BUNDLE", raising=False)

    cfg = get_wazuh_indexer_config()
    assert cfg["verify"] is True
    assert cfg["verify_ssl"] is True

    monkeypatch.setenv("WAZUH_CA_BUNDLE", "/etc/ssl/certs/wazuh-ca.pem")
    cfg_ca = get_wazuh_indexer_config()
    assert cfg_ca["verify"] == "/etc/ssl/certs/wazuh-ca.pem"

    calls = []
    page1 = {
        "hits": {
            "hits": [
                {
                    "_id": "w-1",
                    "sort": ["2026-12-01T10:00:00Z", "w-1"],
                    "_source": {
                        "id": "w-1",
                        "timestamp": "2026-12-01T10:00:00Z",
                        "rule": {"id": "5710", "description": "SSH failed login", "level": 5, "groups": ["sshd", "authentication_failed"]},
                        "agent": {"id": "001", "name": "web-01", "ip": "10.0.0.10"},
                        "data": {"srcip": "203.0.113.5", "dstport": "22", "protocol": "TCP"},
                    },
                }
            ]
        }
    }
    # Duplicate cursor on page 2 to verify duplicate-page loop guard stops cleanly
    page2 = {
        "hits": {
            "hits": [
                {
                    "_id": "w-2",
                    "sort": ["2026-12-01T10:00:00Z", "w-1"],  # same cursor -> stops after page 2
                    "_source": {
                        "id": "w-2",
                        "timestamp": "2026-12-01T10:00:01Z",
                        "rule": {"id": "5710", "description": "SSH failed login", "level": 5},
                        "agent": {"id": "002", "name": "db-01"},
                        "data": {"srcip": "203.0.113.5"},
                    },
                }
            ]
        }
    }

    def fake_post(url, json=None, auth=None, verify=None, timeout=None):
        calls.append({"url": url, "json": json, "verify": verify, "timeout": timeout})
        resp = MagicMock()
        resp.raise_for_status.return_value = None
        resp.json.return_value = page1 if len(calls) == 1 else page2
        return resp

    monkeypatch.setattr(requests, "post", fake_post)
    alerts = fetch_wazuh_alerts(limit=5, since_minutes=30, page_size=1)
    assert len(alerts) == 2
    assert len(calls) == 2
    assert calls[0]["url"] == "https://wazuh-indexer.local:9200/wazuh-alerts-*/_search"
    assert calls[0]["verify"] == "/etc/ssl/certs/wazuh-ca.pem"
    assert "search_after" not in calls[0]["json"]
    assert calls[1]["json"]["search_after"] == ["2026-12-01T10:00:00Z", "w-1"]
    # Missing dstip/port on alert 2 are not fabricated
    assert alerts[1]["destination_port"] is None
    assert alerts[1]["raw_features"] == {}


def test_wazuh_indexer_errors_redact_credentials(monkeypatch) -> None:
    """Verify auth failure, timeout, server error, and malformed response handling without secret leakage."""
    monkeypatch.setenv("WAZUH_ENABLED", "true")
    monkeypatch.setenv("WAZUH_API_USER", "svc_soc")
    monkeypatch.setenv("WAZUH_API_PASSWORD", "SecretWazuhPassword999")

    # 1. Timeout
    monkeypatch.setattr(requests, "post", lambda *a, **kw: (_ for _ in ()).throw(requests.Timeout("timed out")))
    with pytest.raises(WazuhClientError) as exc_to:
        fetch_wazuh_alerts()
    assert "SecretWazuhPassword999" not in str(exc_to.value)

    # 2. HTTP 401 Auth failure
    bad_resp = MagicMock()
    http_err = requests.HTTPError("401 Unauthorized")
    http_err.response = MagicMock(status_code=401)
    bad_resp.raise_for_status.side_effect = http_err
    monkeypatch.setattr(requests, "post", lambda *a, **kw: bad_resp)
    with pytest.raises(WazuhClientError) as exc_auth:
        fetch_wazuh_alerts()
    assert "status=401" in str(exc_auth.value)
    assert "SecretWazuhPassword999" not in str(exc_auth.value)

    # 3. Malformed Indexer JSON (missing hits)
    mal_resp = MagicMock()
    mal_resp.raise_for_status.return_value = None
    mal_resp.json.return_value = {"unexpected": True}
    monkeypatch.setattr(requests, "post", lambda *a, **kw: mal_resp)
    with pytest.raises(WazuhClientError):
        fetch_wazuh_alerts()


def test_wazuh_offline_ndjson_isolation_uid_agents_rbac_and_ml_separation(test_db_session, monkeypatch) -> None:
    """Verify offline NDJSON isolation, line numbers, UID per agent, idempotency, RBAC, and ML separation."""
    client = TestClient(app)
    headers = _auth_headers(client, "wazuh_ndjson")

    viewer = User(
        username="wazuh_viewer",
        email="wazuh_viewer@example.edu",
        hashed_password=hash_password("StrongPassword123"),
        role="viewer",
        is_active=True,
    )
    test_db_session.add(viewer)
    test_db_session.commit()
    test_db_session.refresh(viewer)
    viewer_headers = {"Authorization": f"Bearer {create_access_token(str(viewer.id), extra_claims={'role': 'viewer'})}"}

    # Viewer forbidden on both upload and fetch
    assert client.post("/api/events/wazuh/upload", headers=viewer_headers, files={"file": ("a.json", b"{}", "application/json")}).status_code == 403
    assert client.post("/api/events/wazuh/fetch", headers=viewer_headers).status_code == 403

    future_ts = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
    ndjson = "\n".join([
        "",  # Line 1: empty
        "{bad json",  # Line 2: malformed JSON
        json.dumps({"data": {"srcip": "10.0.0.1"}}),  # Line 3: structurally invalid (missing rule/id)
        json.dumps({  # Line 4: valid agent 001 alert (missing dstport -> None, 0 fabricated ML features)
            "id": "alert-100",
            "timestamp": "2026-12-01T08:00:00+05:30",
            "rule": {"id": "5710", "description": "SSH brute force", "level": 10},
            "agent": {"id": "001", "name": "ssh-host-1", "ip": "10.0.0.10"},
            "data": {"srcip": "198.51.100.7", "dstport": "22"},
            "ground_truth_label": "BENIGN",
            "label_provenance": "ground_truth",
        }),
        json.dumps({  # Line 5: same alert metadata but different agent -> distinct UID!
            "id": "alert-100",
            "timestamp": "2026-12-01T02:30:00Z",
            "rule": {"id": "5710", "description": "SSH brute force", "level": 10},
            "agent": {"id": "002", "name": "ssh-host-2", "ip": "10.0.0.11"},
            "data": {"srcip": "198.51.100.7", "dstport": "22"},
        }),
        json.dumps({  # Line 6: future timestamp -> rejected at line 6
            "id": "alert-future",
            "timestamp": future_ts,
            "rule": {"id": "5710", "level": 5},
            "agent": {"id": "001"},
        }),
    ]).encode("utf-8")

    r1 = client.post(
        "/api/events/wazuh/upload?sensor_id=wazuh-01&capture_session_id=w-sess-1",
        headers=headers,
        files={"file": ("alerts.ndjson", ndjson, "application/x-ndjson")},
    )
    assert r1.status_code == 201, r1.text
    b1 = r1.json()
    assert b1["parsed_records"] == 2
    assert b1["inserted"] == 2
    assert b1["empty_lines_skipped"] == 1
    assert b1["malformed_json_count"] == 1
    assert b1["structurally_invalid_count"] == 1
    assert b1["timestamp_rejected_count"] == 1
    err_map = {e["category"]: e["line_number"] for e in b1["record_errors"]}
    assert err_map["malformed_json"] == 2
    assert err_map["structurally_invalid"] == 3
    assert err_map["invalid_or_future_timestamp"] == 6

    # Re-upload same alerts -> idempotent duplicate skip
    r2 = client.post(
        "/api/events/wazuh/upload?sensor_id=wazuh-01&capture_session_id=w-sess-1",
        headers=headers,
        files={"file": ("alerts.ndjson", ndjson, "application/x-ndjson")},
    )
    assert r2.status_code == 201
    assert r2.json()["inserted"] == 0
    assert r2.json()["duplicates_skipped"] == 2

    rows = test_db_session.query(NetworkEvent).all()
    assert len(rows) == 2
    assert len({r.event_uid for r in rows}) == 2
    assert all(r.ground_truth_label is None for r in rows)
    assert all(r.label_provenance == "ids_alert" for r in rows)
    assert all(r.timestamp_is_explicit is True for r in rows)
    # Protocol not fabricated when missing
    assert all(r.protocol is None for r in rows)

    # Verify ML separation: Wazuh raw_features (1/77) produces low_feature_coverage=True
    ml_pred = predict_event(rows[0].raw_features)
    assert ml_pred["populated_feature_count"] == 1
    assert ml_pred["imputed_feature_count"] == 76
    assert ml_pred["low_feature_coverage"] is True
    assert ml_pred["feature_coverage_warning"] is not None

    # Mocked /api/events/wazuh/fetch endpoint
    monkeypatch.setenv("WAZUH_ENABLED", "true")
    monkeypatch.setenv("WAZUH_API_USER", "svc_soc")
    monkeypatch.setenv("WAZUH_API_PASSWORD", "SecretWazuhPassword999")
    mock_idx_resp = MagicMock()
    mock_idx_resp.raise_for_status.return_value = None
    mock_idx_resp.json.return_value = {
        "hits": {
            "hits": [
                {
                    "_id": "fetch-1",
                    "sort": ["2026-12-01T12:00:00Z", "fetch-1"],
                    "_source": {
                        "id": "fetch-1",
                        "timestamp": "2026-12-01T12:00:00Z",
                        "rule": {"id": "5503", "description": "PAM login failed", "level": 5},
                        "agent": {"id": "003", "name": "app-01"},
                        "data": {},
                    },
                }
            ]
        }
    }
    monkeypatch.setattr(requests, "post", lambda *a, **kw: mock_idx_resp)
    r_fetch = client.post(
        "/api/events/wazuh/fetch?limit=10&since_minutes=60&sensor_id=wazuh-01",
        headers=headers,
    )
    assert r_fetch.status_code == 200, r_fetch.text
    assert r_fetch.json()["fetched_records"] == 1
    assert r_fetch.json()["inserted"] == 1
