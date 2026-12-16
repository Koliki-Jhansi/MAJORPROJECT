"""Tests for automatic upload detection, batch detection, deduplication, and /api/events/summary."""

from datetime import datetime, timedelta, timezone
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
from database.models import DetectionResult, NetworkEvent  # noqa: E402
from main import app  # noqa: E402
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
        json={"username": username, "email": f"{username}@example.edu", "password": "StrongPassword123", "role": "analyst"},
    )
    assert reg.status_code == 201, reg.text
    resp = client.post("/api/auth/login", json={"username_or_email": username, "password": "StrongPassword123"})
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def test_auto_upload_detection_batch_processing_and_summary_counts(isolated_db):
    """Verify auto-detection on CSV upload, duplicate skip, batch processing of pending events, and summary counts."""
    db = isolated_db
    client = TestClient(app)
    headers = _auth_header(client, "batch_mon_analyst")

    bundle = load_trained_bundle()
    cols = list(bundle["feature_columns"])
    medians = [float(v) for v in bundle["imputer"].statistics_]

    # 1. Upload CSV with run_workflow=true (1 full-feature benign row + 1 incomplete row with missing values)
    row1 = ["10.0.0.10", "10.0.0.20", "443", "TCP"] + [str(v) for v in medians]
    row2 = ["10.0.0.11", "10.0.0.21", "80", "TCP"] + ["" for _ in medians]
    csv_header = ["Source IP", "Destination IP", "Destination Port", "Protocol"] + cols
    csv_text = "\n".join([",".join(csv_header), ",".join(row1), ",".join(row2)]) + "\n"

    up_resp = client.post(
        "/api/events/upload?run_workflow=true&max_rows=50",
        headers=headers,
        files={"file": ("batch_auto.csv", csv_text.encode("utf-8"), "text/csv")},
    )
    assert up_resp.status_code == 201, up_resp.text
    up_body = up_resp.json()
    assert up_body["inserted"] == 2
    assert up_body["workflow_executed"] is True
    assert up_body["processed"] == 2
    assert up_body["failed"] == 0
    # Incomplete/missing row must NOT be classified as malicious
    assert up_body["malicious_count"] == 0
    assert up_body["benign_count"] == 2

    # 2. Re-uploading the exact same CSV skips duplicates without re-processing
    dup_resp = client.post(
        "/api/events/upload?run_workflow=true&max_rows=50",
        headers=headers,
        files={"file": ("batch_auto.csv", csv_text.encode("utf-8"), "text/csv")},
    )
    assert dup_resp.status_code == 201
    assert dup_resp.json()["inserted"] == 0
    assert dup_resp.json()["duplicates_skipped"] == 2
    assert dup_resp.json()["processed"] == 0

    # 3. Ingest 2 additional events without running workflow (simulating previously ingested unevaluated events)
    ts = (datetime.now(timezone.utc) - timedelta(minutes=3)).isoformat()
    for idx in range(2):
        r_ing = client.post(
            "/api/events/ingest",
            headers=headers,
            json={
                "source_type": "api",
                "source_ip": f"10.0.1.{idx + 1}",
                "destination_ip": "10.0.0.50",
                "destination_port": 443,
                "protocol": "TCP",
                "event_timestamp": ts,
                "raw_features": {c: m for c, m in zip(cols, medians)},
                "run_workflow": False,
            },
        )
        assert r_ing.status_code == 201, r_ing.text

    # Add one failed event to verify failed_processing_events count
    db.add(
        NetworkEvent(
            event_uid="ev-failed-sample",
            source_type="csv",
            source_ip="10.0.2.1",
            destination_ip="10.0.0.50",
            protocol="TCP",
            event_timestamp=datetime.now(timezone.utc),
            raw_features={},
            status="failed",
        )
    )
    db.commit()

    sum_before = client.get("/api/events/summary", headers=headers).json()
    assert sum_before["total_ingested_events"] == 5
    assert sum_before["successfully_processed_events"] == 2
    assert sum_before["unevaluated_events"] == 2
    assert sum_before["failed_processing_events"] == 1

    # 4. Run one batch detection call for all pending eligible events
    batch_resp = client.post(
        "/api/agents/process-batch",
        headers=headers,
        json={"batch_size": 50, "approved": False},
    )
    assert batch_resp.status_code == 200, batch_resp.text
    b_body = batch_resp.json()
    assert b_body["total_eligible"] == 2
    assert b_body["processed"] == 2
    assert b_body["remaining_unprocessed"] == 0

    # Second batch call processes 0 (no duplicate processing)
    batch_resp_2 = client.post(
        "/api/agents/process-batch",
        headers=headers,
        json={"batch_size": 50, "approved": False},
    )
    assert batch_resp_2.status_code == 200
    assert batch_resp_2.json()["attempted"] == 0
    assert batch_resp_2.json()["processed"] == 0

    sum_after = client.get("/api/events/summary", headers=headers).json()
    assert sum_after["total_ingested_events"] == 5
    assert sum_after["successfully_processed_events"] == 4
    assert sum_after["benign_classifications"] == 4
    assert sum_after["malicious_predictions"] == 0
    assert sum_after["unevaluated_events"] == 0
    assert sum_after["failed_processing_events"] == 1

    # 5. GET /api/events includes classification fields
    ev_list = client.get("/api/events?limit=10", headers=headers).json()
    processed_items = [i for i in ev_list["items"] if i["status"] == "processed"]
    assert len(processed_items) == 4
    assert all(i["predicted_label"] == "BENIGN" for i in processed_items)
    assert db.query(DetectionResult).count() == 4
