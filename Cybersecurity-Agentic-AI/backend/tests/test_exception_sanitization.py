"""Automated security tests verifying exception sanitization across logs, DB, and APIs."""

import logging
import sys
from pathlib import Path

from fastapi.testclient import TestClient
import pandas as pd
from sqlalchemy import create_engine
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from config import get_settings  # noqa: E402
import database.connection as db_conn  # noqa: E402
from database.models import AgentExecutionLog  # noqa: E402
from main import app  # noqa: E402
from ml.predict import _MODEL_CACHE  # noqa: E402
from ml.train_model import train_intrusion_model  # noqa: E402
from security.sanitizer import sanitize_exception, sanitize_text  # noqa: E402
from services import llm_service  # noqa: E402

SECRET_PASSWORD = "SuperSecretDbPassword#2026"
SECRET_JWT = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiI0MiJ9.VerySecretSignature999"
SECRET_API_KEY = "sk-proj-TestSecretApiKey1234567890XYZ"
SECRET_DSN = f"postgresql+psycopg://postgres:{SECRET_PASSWORD}@db.internal.local:5432/cybersecurity_agentic_ai"
SECRET_URL = "https://user99:UrlPass#77@api.external.local/v1/query?api_key=QuerySecretKey88&token=Tok77"


def test_sanitize_text_redacts_all_secret_categories():
    """Verify passwords, JWTs, API keys, DSNs, and sensitive URLs are redacted."""
    raw = (
        f"Failed connecting to {SECRET_DSN} with password={SECRET_PASSWORD} "
        f"Authorization: Bearer {SECRET_JWT} key={SECRET_API_KEY} url={SECRET_URL}"
    )
    sanitized = sanitize_text(raw)

    for leaked in (
        SECRET_PASSWORD,
        SECRET_JWT,
        SECRET_API_KEY,
        SECRET_DSN,
        "UrlPass#77",
        "QuerySecretKey88",
        "Tok77",
    ):
        assert leaked not in sanitized

    assert "[REDACTED_DSN]" in sanitized
    assert "[REDACTED]" in sanitized


def test_sanitize_exception_preserves_type_and_redacts_secrets():
    """Verify exception type is preserved while embedded credentials are removed."""
    exc = RuntimeError(f"Upstream failed with api_key={SECRET_API_KEY} and token={SECRET_JWT}")
    msg = sanitize_exception(exc)
    assert msg.startswith("RuntimeError:")
    assert SECRET_API_KEY not in msg
    assert SECRET_JWT not in msg


def test_langgraph_node_failure_sanitizes_api_db_and_logs(tmp_path: Path, monkeypatch, caplog):
    """Secrets in failing agent exceptions must never leak to API, DB, or logs."""
    dataset_dir = tmp_path / "dataset"
    models_dir = tmp_path / "trained_models"
    dataset_dir.mkdir(parents=True, exist_ok=True)
    models_dir.mkdir(parents=True, exist_ok=True)

    rows = []
    for i in range(20):
        rows.append({"Destination Port": 443, "Flow Duration": 1500.0 + i, "Total Fwd Packets": 5.0, "Label": "BENIGN"})
        rows.append({"Destination Port": 80, "Flow Duration": 92000.0 + i, "Total Fwd Packets": 200.0, "Label": "DDoS"})
    csv_path = dataset_dir / "sample.csv"
    pd.DataFrame(rows).to_csv(csv_path, index=False)

    settings = get_settings()
    monkeypatch.setattr(settings, "dataset_dir", str(dataset_dir))
    monkeypatch.setattr(settings, "trained_models_dir", str(models_dir))
    _MODEL_CACHE["path"] = None
    _MODEL_CACHE["mtime"] = None
    _MODEL_CACHE["bundle"] = None
    train_intrusion_model(csv_path, algorithm="random_forest", output_dir=models_dir, run_cv=False)

    test_engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=test_engine)
    db_conn.Base.metadata.create_all(bind=test_engine)

    def override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[db_conn.get_db] = override_get_db
    client = TestClient(app)

    client.post(
        "/api/auth/register",
        json={
            "username": "sec_auditor",
            "email": "auditor@example.edu",
            "password": "StrongPassword123",
            "role": "admin",
        },
    )
    tok = client.post(
        "/api/auth/login",
        json={"username_or_email": "sec_auditor", "password": "StrongPassword123"},
    ).json()["access_token"]
    headers = {"Authorization": f"Bearer {tok}"}

    def leaky_investigation(*args, **kwargs):
        raise ConnectionError(
            f"DB/LLM failure for {SECRET_DSN} Bearer {SECRET_JWT} api_key={SECRET_API_KEY} url={SECRET_URL}"
        )

    monkeypatch.setattr("agents.investigation_agent.ThreatInvestigationAgent.run", leaky_investigation)

    with caplog.at_level(logging.WARNING):
        resp = client.post(
            "/api/agents/run",
            headers=headers,
            json={
                "raw_event": {
                    "event_uid": "evt-sanitize-1",
                    "source_ip": "203.0.113.90",
                    "destination_ip": "10.0.0.10",
                    "destination_port": 80,
                    "protocol": "TCP",
                    "raw_features": {
                        "Destination Port": 80,
                        "Flow Duration": 92005.0,
                        "Total Fwd Packets": 200.0,
                    },
                }
            },
        )

    try:
        assert resp.status_code == 200
        body = resp.json()
        assert body["status"] == "failed"
        assert body["failed_agent"] == "InvestigationAgent"
        assert "ConnectionError" in body["error"]

        for secret_val in (SECRET_PASSWORD, SECRET_JWT, SECRET_API_KEY, SECRET_DSN, "UrlPass#77", "QuerySecretKey88"):
            assert secret_val not in body["error"]
            assert secret_val not in caplog.text

        db = TestingSessionLocal()
        try:
            log_row = (
                db.query(AgentExecutionLog)
                .filter(AgentExecutionLog.workflow_run_id == body["workflow_run_id"])
                .filter(AgentExecutionLog.status == "failed")
                .one()
            )
            assert "ConnectionError" in (log_row.error_message or "")
            for secret_val in (SECRET_PASSWORD, SECRET_JWT, SECRET_API_KEY, SECRET_DSN):
                assert secret_val not in (log_row.error_message or "")
        finally:
            db.close()
    finally:
        app.dependency_overrides.clear()
        db_conn.Base.metadata.drop_all(bind=test_engine)
        test_engine.dispose()


def test_db_connection_and_llm_error_logs_sanitized(monkeypatch, caplog):
    """DB connection errors and LLM provider failures must sanitize credentials in detail/logs."""
    class BrokenEngine:
        def connect(self):
            raise OperationalError("SELECT 1", {}, Exception(f"failed {SECRET_DSN} password={SECRET_PASSWORD}"))

    monkeypatch.setattr(db_conn, "engine", BrokenEngine())
    with caplog.at_level(logging.WARNING, logger="cybersecurity_soc.database"):
        status_info = db_conn.check_db_connection()

    assert status_info["connected"] is False
    assert "OperationalError" in status_info["detail"]
    assert SECRET_PASSWORD not in status_info["detail"]
    assert SECRET_DSN not in status_info["detail"]
    assert SECRET_PASSWORD not in caplog.text

    class BrokenLLM:
        def invoke(self, _msgs):
            raise RuntimeError(f"Auth failed for Bearer {SECRET_JWT} with api_key={SECRET_API_KEY}")

    caplog.clear()
    monkeypatch.setattr(llm_service, "_get_chat_model", lambda: (BrokenLLM(), "openai"))
    with caplog.at_level(logging.WARNING, logger="cybersecurity_soc.llm"):
        summary, used, provider = llm_service.generate_investigation_narrative({}, "fallback summary")

    assert summary == "fallback summary"
    assert used is False
    assert provider == "none"
    assert SECRET_JWT not in caplog.text
    assert SECRET_API_KEY not in caplog.text
