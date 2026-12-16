"""Tests for ML dataset listing, multi-CSV training, stratified sampling, and target selection."""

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
from ml.predict import _MODEL_CACHE  # noqa: E402
from ml.preprocessing import load_csv_datasets_stratified  # noqa: E402


@pytest.fixture()
def ml_test_env(tmp_path: Path, monkeypatch):
    """Isolated DB and temporary dataset/model directories for dataset management tests."""
    dataset_dir = tmp_path / "dataset"
    models_dir = tmp_path / "trained_models"
    dataset_dir.mkdir(parents=True, exist_ok=True)
    models_dir.mkdir(parents=True, exist_ok=True)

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
    client = TestClient(app)

    client.post(
        "/api/auth/register",
        json={
            "username": "ml_tester",
            "email": "ml_tester@example.edu",
            "password": "StrongPassword123",
            "role": "admin",
        },
    )
    login_resp = client.post(
        "/api/auth/login",
        json={"username_or_email": "ml_tester", "password": "StrongPassword123"},
    )
    headers = {"Authorization": f"Bearer {login_resp.json()['access_token']}"}

    try:
        yield {
            "client": client,
            "headers": headers,
            "dataset_dir": dataset_dir,
            "models_dir": models_dir,
        }
    finally:
        app.dependency_overrides.clear()
        Base.metadata.drop_all(bind=test_engine)
        test_engine.dispose()


def _write_cicids_csv(path: Path, rows_per_class: int = 20, attack_name: str = "DDoS") -> None:
    rng = np.random.default_rng(7)
    rows = []
    for _ in range(rows_per_class):
        rows.append(
            {
                " Destination Port": 443,
                " Flow Duration": float(rng.normal(2000, 250)),
                " Total Fwd Packets": float(rng.integers(5, 12)),
                " Label": "BENIGN",
            }
        )
        rows.append(
            {
                " Destination Port": 80,
                " Flow Duration": float(rng.normal(90000, 4000)),
                " Total Fwd Packets": float(rng.integers(150, 260)),
                " Label": attack_name,
            }
        )
    pd.DataFrame(rows).to_csv(path, index=False)


def _write_unsw_csv(path: Path, rows_per_class: int = 20) -> None:
    rng = np.random.default_rng(11)
    rows = []
    for _ in range(rows_per_class):
        rows.append(
            {
                "dur": float(rng.normal(0.1, 0.02)),
                "spkts": int(rng.integers(4, 10)),
                "sbytes": int(rng.integers(200, 600)),
                "attack_cat": "Normal",
                "label": 0,
            }
        )
        rows.append(
            {
                "dur": float(rng.normal(1.8, 0.3)),
                "spkts": int(rng.integers(40, 80)),
                "sbytes": int(rng.integers(3000, 9000)),
                "attack_cat": "Exploits",
                "label": 1,
            }
        )
        rows.append(
            {
                "dur": float(rng.normal(0.9, 0.15)),
                "spkts": int(rng.integers(15, 35)),
                "sbytes": int(rng.integers(1200, 2500)),
                "attack_cat": "Fuzzers",
                "label": 1,
            }
        )
    pd.DataFrame(rows).to_csv(path, index=False)


def test_list_datasets_metadata_and_class_distribution(ml_test_env):
    """Verify GET /api/ml/datasets lists CSV metadata, targets, and class counts."""
    client = ml_test_env["client"]
    headers = ml_test_env["headers"]
    dataset_dir = ml_test_env["dataset_dir"]

    empty_resp = client.get("/api/ml/datasets", headers=headers)
    assert empty_resp.status_code == 200
    assert empty_resp.json()["count"] == 0

    _write_cicids_csv(dataset_dir / "cicids_part1.csv", rows_per_class=15, attack_name="DDoS")
    _write_unsw_csv(dataset_dir / "unsw_sample.csv", rows_per_class=12)
    (dataset_dir / "empty_bad.csv").write_text("", encoding="utf-8")

    list_resp = client.get("/api/ml/datasets", headers=headers)
    assert list_resp.status_code == 200
    data = list_resp.json()
    assert data["count"] == 3

    by_name = {d["filename"]: d for d in data["datasets"]}
    cicids = by_name["cicids_part1.csv"]
    assert cicids["row_count"] == 30
    assert cicids["target_column"] == "Label"
    assert cicids["class_distribution"] == {"BENIGN": 15, "DDoS": 15}
    assert cicids["file_size_bytes"] > 0

    unsw = by_name["unsw_sample.csv"]
    assert unsw["row_count"] == 36
    assert unsw["target_column"] == "attack_cat"
    assert set(unsw["available_target_columns"]) == {"attack_cat", "label"}
    assert unsw["class_distribution"] == {"Normal": 12, "Exploits": 12, "Fuzzers": 12}

    assert by_name["empty_bad.csv"]["error"] == "CSV file is empty."


def test_train_multiple_csv_files(ml_test_env):
    """Verify POST /api/ml/train combines multiple CSV files cleanly."""
    client = ml_test_env["client"]
    headers = ml_test_env["headers"]
    dataset_dir = ml_test_env["dataset_dir"]

    _write_cicids_csv(dataset_dir / "day1_ddos.csv", rows_per_class=20, attack_name="DDoS")
    _write_cicids_csv(dataset_dir / "day2_portscan.csv", rows_per_class=20, attack_name="PortScan")

    resp = client.post(
        "/api/ml/train",
        headers=headers,
        json={
            "dataset_filenames": ["day1_ddos.csv", "day2_portscan.csv"],
            "algorithm": "random_forest",
            "model_name": "multi_csv_rf",
        },
    )
    assert resp.status_code == 201
    body = resp.json()
    assert body["source_files"] == ["day1_ddos.csv", "day2_portscan.csv"]
    assert set(body["metrics"]["class_labels"]) == {"BENIGN", "DDoS", "PortScan"}

    # Also verify dataset_filename="all" selects all CSVs
    all_resp = client.post(
        "/api/ml/train",
        headers=headers,
        json={"dataset_filename": "all", "algorithm": "xgboost"},
    )
    assert all_resp.status_code == 201
    assert len(all_resp.json()["source_files"]) == 2


def test_unsw_target_column_selection_prevents_leakage(ml_test_env):
    """Verify UNSW-NB15 supports selecting attack_cat (multi-class) or label (binary)."""
    client = ml_test_env["client"]
    headers = ml_test_env["headers"]
    dataset_dir = ml_test_env["dataset_dir"]

    _write_unsw_csv(dataset_dir / "unsw_nb15.csv", rows_per_class=25)

    # Multi-class using attack_cat (3 features only; binary 'label' must be excluded)
    multi_resp = client.post(
        "/api/ml/train",
        headers=headers,
        json={
            "dataset_filename": "unsw_nb15.csv",
            "target_column": "attack_cat",
            "algorithm": "random_forest",
        },
    )
    assert multi_resp.status_code == 201
    multi_data = multi_resp.json()
    assert multi_data["target_column"] == "attack_cat"
    assert set(multi_data["metrics"]["class_labels"]) == {"Normal", "Exploits", "Fuzzers"}
    assert multi_data["feature_count"] == 3

    # Binary using label (3 features only; 'attack_cat' must be excluded)
    bin_resp = client.post(
        "/api/ml/train",
        headers=headers,
        json={
            "dataset_filename": "unsw_nb15.csv",
            "target_column": "label",
            "algorithm": "random_forest",
        },
    )
    assert bin_resp.status_code == 201
    bin_data = bin_resp.json()
    assert bin_data["target_column"] == "label"
    assert set(bin_data["metrics"]["class_labels"]) == {"0", "1"}
    assert bin_data["feature_count"] == 3


def test_chunked_stratified_sampling_preserves_minority_classes(tmp_path: Path):
    """Verify chunked stratified sampling preserves minority classes under tight max_rows."""
    csv_path = tmp_path / "imbalanced.csv"
    rows = []
    for i in range(160):
        rows.append({"f1": float(i), "f2": float(i * 2), "Label": "BENIGN"})
    for i in range(15):
        rows.append({"f1": float(1000 + i), "f2": float(2000 + i), "Label": "DDoS"})
    for i in range(5):
        rows.append({"f1": float(5000 + i), "f2": float(6000 + i), "Label": "Bot"})
    pd.DataFrame(rows).to_csv(csv_path, index=False)

    sampled_df, info = load_csv_datasets_stratified(
        csv_path,
        target_column="Label",
        max_rows=50,
        chunk_size=30,
    )
    assert info["sampled"] is True
    assert info["total_source_rows"] == 180
    assert len(sampled_df) <= 50
    counts = sampled_df["Label"].value_counts().to_dict()
    assert set(counts.keys()) == {"BENIGN", "DDoS", "Bot"}
    assert counts["Bot"] >= 2


def test_invalid_and_missing_dataset_validation(ml_test_env):
    """Verify proper 400/404/422 errors for missing, invalid, or malformed datasets."""
    client = ml_test_env["client"]
    headers = ml_test_env["headers"]
    dataset_dir = ml_test_env["dataset_dir"]

    # Missing file -> 404
    missing = client.post(
        "/api/ml/train",
        headers=headers,
        json={"dataset_filename": "does_not_exist.csv"},
    )
    assert missing.status_code == 404

    # Path traversal -> 400
    traversal = client.post(
        "/api/ml/train",
        headers=headers,
        json={"dataset_filename": "../secret.csv"},
    )
    assert traversal.status_code == 400

    # Non-CSV -> 400
    (dataset_dir / "notes.txt").write_text("hello", encoding="utf-8")
    non_csv = client.post(
        "/api/ml/train",
        headers=headers,
        json={"dataset_filename": "notes.txt"},
    )
    assert non_csv.status_code == 400

    # Empty CSV -> 400
    (dataset_dir / "empty.csv").write_text("", encoding="utf-8")
    empty_csv = client.post(
        "/api/ml/train",
        headers=headers,
        json={"dataset_filename": "empty.csv"},
    )
    assert empty_csv.status_code == 400

    # Invalid target_column -> 400
    _write_cicids_csv(dataset_dir / "valid.csv", rows_per_class=12)
    bad_target = client.post(
        "/api/ml/train",
        headers=headers,
        json={"dataset_filename": "valid.csv", "target_column": "NonExistentCol"},
    )
    assert bad_target.status_code == 400

    # Neither dataset_filename nor dataset_filenames -> 422
    no_source = client.post("/api/ml/train", headers=headers, json={"algorithm": "random_forest"})
    assert no_source.status_code == 422


def test_resolved_dataset_dir_never_duplicates_backend_segment():
    """Verify relative ./backend/dataset resolves to PROJECT_ROOT/backend/dataset."""
    from config import PROJECT_ROOT, Settings

    s = Settings(dataset_dir="./backend/dataset", trained_models_dir="./backend/trained_models")
    assert s.resolved_dataset_dir == (PROJECT_ROOT / "backend" / "dataset").resolve()
    assert s.resolved_trained_models_dir == (PROJECT_ROOT / "backend" / "trained_models").resolve()
    assert "backend\\backend" not in str(s.resolved_dataset_dir).lower()


def test_nested_dataset_folder_discovery_and_training(ml_test_env):
    """Verify GET /api/ml/datasets and POST /api/ml/train support nested subfolders."""
    client = ml_test_env["client"]
    headers = ml_test_env["headers"]
    dataset_dir = ml_test_env["dataset_dir"]

    nested_dir = dataset_dir / "MachineLearningCVE"
    nested_dir.mkdir(parents=True, exist_ok=True)
    _write_cicids_csv(nested_dir / "nested_ddos.csv", rows_per_class=18, attack_name="DDoS")

    list_resp = client.get("/api/ml/datasets", headers=headers)
    assert list_resp.status_code == 200
    data = list_resp.json()
    assert data["count"] == 1
    item = data["datasets"][0]
    assert item["filename"] == "nested_ddos.csv"
    assert item["relative_path"] == "MachineLearningCVE/nested_ddos.csv"
    assert item["row_count"] == 36
    assert item["target_column"] == "Label"
    assert item["class_distribution"] == {"BENIGN": 18, "DDoS": 18}

    # Train using explicit nested relative_path
    rel_train = client.post(
        "/api/ml/train",
        headers=headers,
        json={"dataset_filename": "MachineLearningCVE/nested_ddos.csv", "algorithm": "random_forest"},
    )
    assert rel_train.status_code == 201
    assert rel_train.json()["source_files"] == ["nested_ddos.csv"]

    # Train using unique nested filename alone
    name_train = client.post(
        "/api/ml/train",
        headers=headers,
        json={"dataset_filename": "nested_ddos.csv", "algorithm": "random_forest"},
    )
    assert name_train.status_code == 201


def test_configurable_n_jobs_and_float32_memory_optimization(ml_test_env):
    """Verify configurable n_jobs (default 2, explicit override) and float32 sampling."""
    import joblib
    from ml.train_model import train_intrusion_model

    client = ml_test_env["client"]
    headers = ml_test_env["headers"]
    dataset_dir = ml_test_env["dataset_dir"]
    models_dir = ml_test_env["models_dir"]

    csv_path = dataset_dir / "mem_opt.csv"
    _write_cicids_csv(csv_path, rows_per_class=30, attack_name="DDoS")

    # Default n_jobs should be 2 (safe for 8 GB RAM)
    default_res = train_intrusion_model(
        dataset_path=csv_path,
        algorithm="random_forest",
        max_rows=40,
        output_dir=models_dir,
    )
    assert default_res["n_jobs"] == 2
    bundle = joblib.load(default_res["artifact_path"])
    assert bundle["model"].n_jobs == 2

    # Explicit n_jobs override via API
    api_resp = client.post(
        "/api/ml/train",
        headers=headers,
        json={
            "dataset_filename": "mem_opt.csv",
            "algorithm": "random_forest",
            "max_rows": 40,
            "n_jobs": 4,
        },
    )
    assert api_resp.status_code == 201
    assert api_resp.json()["n_jobs"] == 4

    # Verify float32 conversion happens after splitting while preserving float64 pre-split
    from ml.preprocessing import preprocess_dataset

    sampled_df, info = load_csv_datasets_stratified(csv_path, max_rows=40, chunk_size=20)
    assert info["sampled"] is True
    assert str(sampled_df["Flow Duration"].dtype) == "float64"
    prep = preprocess_dataset(sampled_df, test_size=0.2, random_state=42)
    assert str(prep.X_train.dtype) == "float32"
    assert str(prep.X_test.dtype) == "float32"
