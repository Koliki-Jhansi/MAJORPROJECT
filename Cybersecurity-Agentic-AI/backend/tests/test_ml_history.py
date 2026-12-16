"""Tests for read-only GET /api/ml/history endpoint."""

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
from database.models import ModelTrainingHistory  # noqa: E402
from main import app  # noqa: E402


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


def _auth_header(client: TestClient) -> dict[str, str]:
    client.post(
        "/api/auth/register",
        json={
            "username": "hist_analyst",
            "email": "hist_analyst@example.edu",
            "password": "StrongPassword123",
            "role": "analyst",
        },
    )
    token = client.post(
        "/api/auth/login",
        json={"username_or_email": "hist_analyst", "password": "StrongPassword123"},
    ).json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def test_ml_history_auth_empty_sorting_limit_and_sanitization(test_db_session):
    """Verify 401 auth, empty history, newest-first sorting, limit, macro_f1, and no path leakage."""
    db = test_db_session
    client = TestClient(app)

    # 1. Authentication required
    assert client.get("/api/ml/history").status_code == 401

    headers = _auth_header(client)

    # 2. Empty history
    empty_resp = client.get("/api/ml/history", headers=headers)
    assert empty_resp.status_code == 200
    assert empty_resp.json() == {"total": 0, "count": 0, "items": []}

    # 3. Seed RF (older) and XGBoost (newer, active)
    t0 = datetime(2026, 12, 3, 18, 0, tzinfo=timezone.utc)
    rf_row = ModelTrainingHistory(
        model_name="cicids2017_rf_200k_clean",
        algorithm="random_forest",
        dataset_name="cicids2017_prepared.csv",
        dataset_rows=200000,
        feature_count=77,
        accuracy=0.99785,
        precision_score=0.9978,
        recall_score=0.99785,
        f1_score=0.997804,
        false_positive_rate=0.000873,
        confusion_matrix=[[90, 10], [5, 95]],
        class_labels=["BENIGN", "DDoS"],
        artifact_path="C:\\secret\\internal\\trained_models\\rf.joblib",
        is_active=False,
        created_at=t0,
    )
    xgb_row = ModelTrainingHistory(
        model_name="cicids2017_xgb_200k_clean",
        algorithm="xgboost",
        dataset_name="cicids2017_prepared.csv",
        dataset_rows=200000,
        feature_count=77,
        accuracy=0.9984,
        precision_score=0.998346,
        recall_score=0.9984,
        f1_score=0.998361,
        false_positive_rate=0.000752,
        confusion_matrix=[[98, 2], [1, 99]],
        class_labels=["BENIGN", "DDoS"],
        artifact_path="C:\\secret\\internal\\trained_models\\xgb.joblib",
        is_active=True,
        created_at=t0 + timedelta(minutes=15),
    )
    db.add_all([rf_row, xgb_row])
    db.commit()

    # 4. Full retrieval: newest first (XGBoost then RF)
    resp = client.get("/api/ml/history", headers=headers)
    assert resp.status_code == 200
    body = resp.json()
    assert body["total"] == 2
    assert body["count"] == 2
    assert body["items"][0]["model_name"] == "cicids2017_xgb_200k_clean"
    assert body["items"][0]["is_active"] is True
    assert body["items"][0]["macro_f1"] is not None
    assert body["items"][0]["test_support_total"] == 200
    assert body["items"][1]["model_name"] == "cicids2017_rf_200k_clean"
    assert body["items"][1]["is_active"] is False

    # 5. Sensitive path / internal field exclusion
    raw_text = resp.text
    assert "artifact_path" not in raw_text
    assert "rf.joblib" not in raw_text
    assert "xgb.joblib" not in raw_text
    assert "C:\\\\secret" not in raw_text

    # 6. Limit behavior
    limited = client.get("/api/ml/history?limit=1", headers=headers)
    assert limited.status_code == 200
    lim_body = limited.json()
    assert lim_body["total"] == 2
    assert lim_body["count"] == 1
    assert lim_body["items"][0]["model_name"] == "cicids2017_xgb_200k_clean"
