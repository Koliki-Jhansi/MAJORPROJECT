"""End-to-end integration tests for ML, 6 agents, LangGraph, and all FastAPI routers."""

import io
import sys
from pathlib import Path

from fastapi.testclient import TestClient
import numpy as np
import pandas as pd
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from config import get_settings  # noqa: E402
from database.connection import Base, get_db  # noqa: E402
from main import app  # noqa: E402
from ml.predict import _MODEL_CACHE, predict_event  # noqa: E402
from ml.train_model import train_intrusion_model  # noqa: E402
from security.policies import evaluate_response_policy  # noqa: E402


def _build_synthetic_cicids_df(rows_per_class: int = 40) -> pd.DataFrame:
    """Create a realistic CICIDS2017-schema DataFrame for deterministic unit/API testing."""
    rng = np.random.default_rng(42)
    records = []

    for _ in range(rows_per_class):
        records.append(
            {
                "Destination Port": 443,
                "Flow Duration": float(rng.normal(2000, 300)),
                "Total Fwd Packets": float(rng.integers(4, 15)),
                "Total Backward Packets": float(rng.integers(4, 15)),
                "Flow Bytes/s": float(rng.normal(1200, 200)),
                "Flow Packets/s": float(rng.normal(25, 5)),
                "SYN Flag Count": 1,
                "RST Flag Count": 0,
                "ACK Flag Count": 1,
                "Label": "BENIGN",
            }
        )
        records.append(
            {
                "Destination Port": 80,
                "Flow Duration": float(rng.normal(95000, 5000)),
                "Total Fwd Packets": float(rng.integers(120, 300)),
                "Total Backward Packets": float(rng.integers(0, 3)),
                "Flow Bytes/s": float(rng.normal(450000, 25000)),
                "Flow Packets/s": float(rng.normal(4500, 400)),
                "SYN Flag Count": 1,
                "RST Flag Count": 0,
                "ACK Flag Count": 0,
                "Label": "DDoS",
            }
        )
        records.append(
            {
                "Destination Port": 22,
                "Flow Duration": float(rng.normal(12000, 1500)),
                "Total Fwd Packets": float(rng.integers(20, 40)),
                "Total Backward Packets": float(rng.integers(15, 30)),
                "Flow Bytes/s": float(rng.normal(18000, 2000)),
                "Flow Packets/s": float(rng.normal(350, 40)),
                "SYN Flag Count": 1,
                "RST Flag Count": 1,
                "ACK Flag Count": 1,
                "Label": "SSH-Patator",
            }
        )

    return pd.DataFrame(records)


@pytest.fixture()
def isolated_env(tmp_path: Path, monkeypatch):
    """Provide isolated SQLite DB, temporary dataset/model dirs, and clean ML cache."""
    dataset_dir = tmp_path / "dataset"
    models_dir = tmp_path / "trained_models"
    dataset_dir.mkdir(parents=True, exist_ok=True)
    models_dir.mkdir(parents=True, exist_ok=True)

    df = _build_synthetic_cicids_df(rows_per_class=35)
    csv_path = dataset_dir / "cicids_sample.csv"
    df.to_csv(csv_path, index=False)

    settings = get_settings()
    monkeypatch.setattr(settings, "dataset_dir", str(dataset_dir))
    monkeypatch.setattr(settings, "trained_models_dir", str(models_dir))
    _MODEL_CACHE["path"] = None
    _MODEL_CACHE["mtime"] = None
    _MODEL_CACHE["bundle"] = None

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
    try:
        yield {
            "client": TestClient(app),
            "dataset_dir": dataset_dir,
            "models_dir": models_dir,
            "csv_path": csv_path,
        }
    finally:
        app.dependency_overrides.clear()
        Base.metadata.drop_all(bind=test_engine)
        test_engine.dispose()


def _register_and_auth_headers(client: TestClient) -> dict[str, str]:
    """Helper to create an analyst account and return Authorization headers."""
    client.post(
        "/api/auth/register",
        json={
            "username": "soc_lead",
            "email": "lead@example.edu",
            "password": "SecurePassword123",
            "full_name": "SOC Lead",
            "role": "admin",
        },
    )
    login_resp = client.post(
        "/api/auth/login",
        json={"username_or_email": "soc_lead", "password": "SecurePassword123"},
    )
    assert login_resp.status_code == 200
    token = login_resp.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def test_ml_training_rf_and_xgboost(isolated_env):
    """Verify leak-free training, evaluation metrics, and prediction for RF and XGBoost."""
    csv_path = isolated_env["csv_path"]
    models_dir = isolated_env["models_dir"]

    rf_result = train_intrusion_model(
        dataset_path=csv_path,
        algorithm="random_forest",
        output_dir=models_dir,
    )
    assert rf_result["metrics"]["accuracy"] >= 0.9
    assert "false_positive_rate" in rf_result["metrics"]
    assert len(rf_result["metrics"]["confusion_matrix"]) == 3

    xgb_result = train_intrusion_model(
        dataset_path=csv_path,
        algorithm="xgboost",
        output_dir=models_dir,
    )
    assert xgb_result["metrics"]["accuracy"] >= 0.9

    pred_ddos = predict_event(
        {
            "Destination Port": 80,
            "Flow Duration": 96000.0,
            "Total Fwd Packets": 200.0,
            "Total Backward Packets": 1.0,
            "Flow Bytes/s": 460000.0,
            "Flow Packets/s": 4600.0,
            "SYN Flag Count": 1,
            "RST Flag Count": 0,
            "ACK Flag Count": 0,
        },
        model_path=rf_result["artifact_path"],
    )
    assert pred_ddos["is_malicious"] is True
    assert pred_ddos["attack_category"] == "DDoS"


def test_security_policy_blocks_protected_ip_and_requires_approval():
    """Verify policy engine prevents blocking loopback IPs and enforces approval."""
    loopback_decision = evaluate_response_policy("simulate_block_ip", "Critical", "127.0.0.1")
    assert loopback_decision.policy_allowed is False

    external_decision = evaluate_response_policy("simulate_block_ip", "Critical", "93.184.216.50")
    assert external_decision.policy_allowed is True
    assert external_decision.requires_approval is True
    assert external_decision.simulation_mode is True


def test_full_end_to_end_api_and_langgraph_workflow(isolated_env):
    """Exercise every router: Auth, ML, Events, LangGraph Agents, Incidents, Response, Reports."""
    client: TestClient = isolated_env["client"]
    headers = _register_and_auth_headers(client)

    # 1. OpenAPI contains all expected routes
    openapi_paths = set(client.get("/openapi.json").json()["paths"].keys())
    expected_paths = {
        "/",
        "/health",
        "/api/auth/register",
        "/api/auth/login",
        "/api/auth/me",
        "/api/dashboard/stats",
        "/api/events/ingest",
        "/api/events/upload",
        "/api/events",
        "/api/events/{event_id}",
        "/api/ml/train",
        "/api/ml/predict",
        "/api/ml/evaluation",
        "/api/agents/run",
        "/api/agents/status",
        "/api/agents/logs",
        "/api/incidents",
        "/api/incidents/{incident_id}",
        "/api/incidents/{incident_id}/approve",
        "/api/incidents/{incident_id}/reject",
        "/api/response/simulate",
        "/api/response/history",
        "/api/reports",
        "/api/reports/{report_id}",
        "/api/feedback",
    }
    assert expected_paths.issubset(openapi_paths)

    # 2. Train ML model via API
    train_resp = client.post(
        "/api/ml/train",
        headers=headers,
        json={"dataset_filename": "cicids_sample.csv", "algorithm": "random_forest"},
    )
    assert train_resp.status_code == 201
    assert train_resp.json()["metrics"]["accuracy"] >= 0.9

    eval_resp = client.get("/api/ml/evaluation", headers=headers)
    assert eval_resp.status_code == 200
    assert eval_resp.json()["source"] == "database"

    # 3. Upload CSV events via API
    sample_csv = (
        "Source IP,Destination IP,Source Port,Destination Port,Protocol,Flow Duration,"
        "Total Fwd Packets,Total Backward Packets,Flow Bytes/s,Flow Packets/s,"
        "SYN Flag Count,RST Flag Count,ACK Flag Count\n"
        "198.51.100.10,10.0.0.5,51234,443,TCP,2100,8,8,1150,24,1,0,1\n"
    ).encode("utf-8")
    upload_resp = client.post(
        "/api/events/upload",
        headers=headers,
        files={"file": ("traffic.csv", io.BytesIO(sample_csv), "text/csv")},
    )
    assert upload_resp.status_code == 201
    assert upload_resp.json()["inserted"] == 1

    # Ingest + list + detail
    ingest_resp = client.post(
        "/api/events/ingest",
        headers=headers,
        json={
            "source_ip": "203.0.113.77",
            "destination_ip": "10.0.0.8",
            "source_port": 44444,
            "destination_port": 80,
            "protocol": "TCP",
            "raw_features": {
                "Destination Port": 80,
                "Flow Duration": 96000.0,
                "Total Fwd Packets": 210.0,
                "Total Backward Packets": 1.0,
                "Flow Bytes/s": 460000.0,
                "Flow Packets/s": 4600.0,
                "SYN Flag Count": 1,
                "RST Flag Count": 0,
                "ACK Flag Count": 0,
            },
        },
    )
    assert ingest_resp.status_code == 201
    ingested_id = ingest_resp.json()["id"]

    events_list = client.get("/api/events", headers=headers)
    assert events_list.status_code == 200
    assert events_list.json()["total"] == 2

    event_detail = client.get(f"/api/events/{ingested_id}", headers=headers)
    assert event_detail.status_code == 200

    # Direct ML predict on stored event
    pred_resp = client.post(
        "/api/ml/predict",
        headers=headers,
        json={"event_id": ingested_id},
    )
    assert pred_resp.status_code == 200
    assert pred_resp.json()["is_malicious"] is True

    # 4. Run LangGraph workflow on BENIGN event -> conditional short-circuit (2 agents only)
    benign_run = client.post(
        "/api/agents/run",
        headers=headers,
        json={
            "raw_event": {
                "source_ip": "198.51.100.20",
                "destination_ip": "10.0.0.15",
                "source_port": 55000,
                "destination_port": 443,
                "protocol": "TCP",
                "raw_features": {
                    "Destination Port": 443,
                    "Flow Duration": 1950.0,
                    "Total Fwd Packets": 7.0,
                    "Total Backward Packets": 7.0,
                    "Flow Bytes/s": 1180.0,
                    "Flow Packets/s": 24.0,
                    "SYN Flag Count": 1,
                    "RST Flag Count": 0,
                    "ACK Flag Count": 1,
                },
            }
        },
    )
    assert benign_run.status_code == 200
    benign_data = benign_run.json()
    assert benign_data["detection"]["is_malicious"] is False
    assert benign_data["incident_id"] is None
    assert [log["agent_name"] for log in benign_data["execution_logs"]] == [
        "MonitoringAgent",
        "DetectionAgent",
    ]

    # 5. Run LangGraph workflow on MALICIOUS DDoS event -> all 6 agents + Incident created
    attack_run = client.post(
        "/api/agents/run",
        headers=headers,
        json={
            "raw_event": {
                "source_ip": "93.184.216.99",
                "destination_ip": "10.0.0.10",
                "source_port": 39120,
                "destination_port": 80,
                "protocol": "TCP",
                "raw_features": {
                    "Destination Port": 80,
                    "Flow Duration": 97000.0,
                    "Total Fwd Packets": 220.0,
                    "Total Backward Packets": 1.0,
                    "Flow Bytes/s": 455000.0,
                    "Flow Packets/s": 4550.0,
                    "SYN Flag Count": 1,
                    "RST Flag Count": 0,
                    "ACK Flag Count": 0,
                },
            }
        },
    )
    assert attack_run.status_code == 200
    attack_data = attack_run.json()
    assert attack_data["detection"]["is_malicious"] is True
    assert attack_data["incident_id"] is not None
    assert len(attack_data["execution_logs"]) == 6
    incident_id = attack_data["incident_id"]

    # Check agent status & logs endpoints
    assert client.get("/api/agents/status", headers=headers).status_code == 200
    logs_resp = client.get("/api/agents/logs", headers=headers)
    assert logs_resp.status_code == 200
    assert logs_resp.json()["count"] >= 8

    # 6. Incident details, human approval, response simulation & history
    inc_list = client.get("/api/incidents", headers=headers)
    assert inc_list.status_code == 200
    assert inc_list.json()["count"] == 1

    inc_detail = client.get(f"/api/incidents/{incident_id}", headers=headers)
    assert inc_detail.status_code == 200
    assert inc_detail.json()["investigation"]["mitre_techniques"]

    approve_resp = client.post(f"/api/incidents/{incident_id}/approve", headers=headers)
    assert approve_resp.status_code == 200
    assert approve_resp.json()["incident_status"] == "simulated_response"
    assert approve_resp.json()["is_actual_containment"] is False

    # Simulate another action & reject flow on a fresh simulated action
    sim_resp = client.post(
        "/api/response/simulate",
        headers=headers,
        json={
            "incident_id": incident_id,
            "action_type": "simulate_block_ip",
            "target_ip": "93.184.216.99",
            "approved": False,
        },
    )
    assert sim_resp.status_code == 201
    assert sim_resp.json()["approval_status"] == "pending"

    reject_resp = client.post(
        f"/api/incidents/{incident_id}/reject",
        headers=headers,
        json={"reason": "Rejected during integration test"},
    )
    assert reject_resp.status_code == 200
    assert reject_resp.json()["incident_status"] == "rejected"

    history_resp = client.get("/api/response/history", headers=headers)
    assert history_resp.status_code == 200
    assert history_resp.json()["count"] >= 2

    # 7. Reports & Feedback
    reports_resp = client.get("/api/reports", headers=headers)
    assert reports_resp.status_code == 200
    assert reports_resp.json()["count"] == 1

    report_detail = client.get(f"/api/reports/{incident_id}", headers=headers)
    assert report_detail.status_code == 200

    fb_resp = client.post(
        "/api/feedback",
        headers=headers,
        json={
            "incident_id": incident_id,
            "verdict": "true_positive",
            "corrected_label": "DDoS",
            "notes": "Verified synthetic DDoS test flow.",
        },
    )
    assert fb_resp.status_code == 201

    # 8. Dashboard stats reflect actual persisted counts
    stats_resp = client.get("/api/dashboard/stats", headers=headers)
    assert stats_resp.status_code == 200
    stats = stats_resp.json()
    assert stats["total_events"] == 4
    assert stats["malicious_events"] >= 2
    assert stats["normal_events"] >= 1
