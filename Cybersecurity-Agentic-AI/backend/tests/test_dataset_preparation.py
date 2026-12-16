"""Tests for chunked CICIDS2017 dataset preparation, validation, and rare-class preservation."""

import json
import sys
import threading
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
from ml.prepare_dataset import (  # noqa: E402
    PreparationInProgressError,
    normalize_cicids_label,
    prepare_cicids_dataset,
    validate_compatible_headers,
)
from ml.preprocessing import preprocess_dataset  # noqa: E402


@pytest.fixture()
def prep_test_env(tmp_path: Path, monkeypatch):
    """Isolated DB and temp dataset directory for preparation pipeline tests."""
    dataset_dir = tmp_path / "dataset"
    raw_dir = dataset_dir / "MachineLearningCVE"
    raw_dir.mkdir(parents=True, exist_ok=True)

    settings = get_settings()
    monkeypatch.setattr(settings, "dataset_dir", str(dataset_dir))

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
            "username": "prep_tester",
            "email": "prep_tester@example.edu",
            "password": "StrongPassword123",
            "role": "admin",
        },
    )
    login_resp = client.post(
        "/api/auth/login",
        json={"username_or_email": "prep_tester", "password": "StrongPassword123"},
    )
    headers = {"Authorization": f"Bearer {login_resp.json()['access_token']}"}

    try:
        yield {"client": client, "headers": headers, "dataset_dir": dataset_dir, "raw_dir": raw_dir}
    finally:
        app.dependency_overrides.clear()
        Base.metadata.drop_all(bind=test_engine)
        test_engine.dispose()


def test_label_normalization_handles_cicids_encoding_artifacts():
    """Verify Web Attack replacement characters and whitespace normalize consistently."""
    assert normalize_cicids_label("Web Attack \ufffd Brute Force") == "Web Attack - Brute Force"
    assert normalize_cicids_label("Web Attack ? XSS") == "Web Attack - XSS"
    assert normalize_cicids_label("  BENIGN  ") == "BENIGN"
    assert normalize_cicids_label(None) == ""


def test_incompatible_headers_raise_value_error(tmp_path: Path):
    """Verify mismatched feature columns across CSV files are rejected."""
    f1 = tmp_path / "part1.csv"
    f2 = tmp_path / "part2.csv"
    pd.DataFrame([{"Destination Port": 80, "Flow Duration": 100, "Label": "BENIGN"}]).to_csv(f1, index=False)
    pd.DataFrame([{"Destination Port": 80, "Wrong Column": 100, "Label": "DDoS"}]).to_csv(f2, index=False)

    with pytest.raises(ValueError, match="Incompatible columns"):
        validate_compatible_headers([f1, f2])


def test_prepare_cicids_dataset_cleans_deduplicates_and_preserves_rare_classes(tmp_path: Path):
    """Verify chunked cleaning, NaN/Inf handling, deduplication, rare-class preservation, and report."""
    raw_dir = tmp_path / "raw"
    out_dir = tmp_path / "prepared"
    raw_dir.mkdir(parents=True, exist_ok=True)

    file1 = raw_dir / "day1.csv"
    file2 = raw_dir / "day2.csv"

    df1 = pd.DataFrame(
        [
            {" Destination Port": 443, " Flow Duration": 1000.0, " Flow Bytes/s": 500.0, " Label": "BENIGN"},
            {" Destination Port": 443, " Flow Duration": 1000.0, " Flow Bytes/s": 500.0, " Label": "BENIGN"},  # duplicate
            {" Destination Port": 80, " Flow Duration": 2000.0, " Flow Bytes/s": np.inf, " Label": "BENIGN"},  # inf -> dropped
            {" Destination Port": 80, " Flow Duration": 3000.0, " Flow Bytes/s": np.nan, " Label": "BENIGN"},  # nan -> dropped
            {" Destination Port": 80, " Flow Duration": 4000.0, " Flow Bytes/s": 100.0, " Label": ""},  # invalid label
        ]
    )
    df2 = pd.DataFrame(
        [
            {" Destination Port": 80, " Flow Duration": 90000.0, " Flow Bytes/s": 400000.0, " Label": "DDoS"},
            {" Destination Port": 444, " Flow Duration": 5000.0, " Flow Bytes/s": np.nan, " Label": "Heartbleed"},  # rare class preserved!
            {" Destination Port": 80, " Flow Duration": 7000.0, " Flow Bytes/s": 1200.0, " Label": "Web Attack \ufffd XSS"},
        ]
    )
    df1.to_csv(file1, index=False)
    df2.to_csv(file2, index=False)

    report = prepare_cicids_dataset(
        csv_paths=[file1, file2],
        output_dir=out_dir,
        chunk_size=2,
        deduplicate=True,
        rare_class_threshold=3,
    )

    assert report["original_rows"] == 8
    assert report["invalid_label_rows_removed"] == 1
    assert report["infinite_values_detected"] == 1
    assert report["missing_values_detected"] == 3  # 1 inf->nan + 2 original nans
    assert report["duplicate_rows_detected"] == 1
    assert report["duplicate_rows_removed"] == 1
    assert report["invalid_feature_rows_removed"] == 2  # BENIGN inf & nan rows dropped
    assert report["final_rows"] == 4  # 1 BENIGN + 1 DDoS + 1 Heartbleed + 1 Web Attack - XSS
    assert report["feature_count"] == 3
    assert report["target_column"] == "Label"
    assert report["class_distribution_after"]["Heartbleed"] == 1
    assert report["class_distribution_after"]["Web Attack - XSS"] == 1
    assert report["rare_classes_preserved"]["Heartbleed"] == {"before": 1, "after": 1}

    prepared_csv = Path(report["prepared_dataset_path"])
    assert prepared_csv.is_file()
    assert Path(report["report_path"]).is_file()
    # Original files remain untouched
    assert len(pd.read_csv(file1)) == 5
    assert len(pd.read_csv(file2)) == 3


def test_prepare_endpoints_and_report_retrieval(prep_test_env):
    """Verify POST /api/ml/prepare and GET /api/ml/prepare/report integration."""
    client: TestClient = prep_test_env["client"]
    headers = prep_test_env["headers"]
    raw_dir = prep_test_env["raw_dir"]

    # Before running preparation, report returns 404
    assert client.get("/api/ml/prepare/report", headers=headers).status_code == 404

    pd.DataFrame(
        [
            {"Destination Port": 443, "Flow Duration": 1200.0, "Label": "BENIGN"},
            {"Destination Port": 80, "Flow Duration": 85000.0, "Label": "DDoS"},
        ]
    ).to_csv(raw_dir / "part_a.csv", index=False)

    prep_resp = client.post(
        "/api/ml/prepare",
        headers=headers,
        json={"dataset_filename": "all", "chunk_size": 100},
    )
    assert prep_resp.status_code == 201
    body = prep_resp.json()
    assert body["original_rows"] == 2
    assert body["final_rows"] == 2

    get_report = client.get("/api/ml/prepare/report", headers=headers)
    assert get_report.status_code == 200
    assert get_report.json()["final_rows"] == 2


def test_repeated_preparation_is_idempotent_without_appending(tmp_path: Path):
    """Running preparation twice must overwrite atomically and never append prior rows."""
    raw_dir = tmp_path / "raw"
    out_dir = tmp_path / "prepared"
    raw_dir.mkdir(parents=True, exist_ok=True)
    csv_file = raw_dir / "sample.csv"
    pd.DataFrame(
        [
            {"Destination Port": 443, "Flow Duration": 1000.0, "Label": "BENIGN"},
            {"Destination Port": 80, "Flow Duration": 90000.0, "Label": "DDoS"},
            {"Destination Port": 80, "Flow Duration": 90000.0, "Label": "DDoS"},
        ]
    ).to_csv(csv_file, index=False)

    r1 = prepare_cicids_dataset([csv_file], output_dir=out_dir, chunk_size=2)
    r2 = prepare_cicids_dataset([csv_file], output_dir=out_dir, chunk_size=2)

    assert r1["final_rows"] == 2
    assert r2["final_rows"] == 2
    assert r1["class_distribution_after"] == r2["class_distribution_after"]
    assert len(pd.read_csv(r2["prepared_dataset_path"])) == 2


def test_simultaneous_preparation_blocked_by_lock(tmp_path: Path, monkeypatch):
    """Two simultaneous preparation requests must not run concurrently or corrupt output."""
    raw_dir = tmp_path / "raw"
    out_dir = tmp_path / "prepared"
    raw_dir.mkdir(parents=True, exist_ok=True)
    csv_file = raw_dir / "slow.csv"
    pd.DataFrame(
        [
            {"Destination Port": 443, "Flow Duration": 1000.0, "Label": "BENIGN"},
            {"Destination Port": 80, "Flow Duration": 90000.0, "Label": "DDoS"},
        ]
    ).to_csv(csv_file, index=False)

    entered = threading.Event()
    release = threading.Event()
    orig_read_csv = pd.read_csv

    def slow_read_csv(*args, **kwargs):
        if kwargs.get("chunksize") is not None:
            entered.set()
            release.wait(timeout=3.0)
        return orig_read_csv(*args, **kwargs)

    monkeypatch.setattr("ml.prepare_dataset.pd.read_csv", slow_read_csv)

    results = {}

    def first_job():
        results["first"] = prepare_cicids_dataset([csv_file], output_dir=out_dir, chunk_size=1)

    t = threading.Thread(target=first_job)
    t.start()
    assert entered.wait(timeout=3.0)

    with pytest.raises(PreparationInProgressError):
        prepare_cicids_dataset([csv_file], output_dir=out_dir, chunk_size=1)

    release.set()
    t.join(timeout=5.0)
    assert results["first"]["final_rows"] == 2


def test_failure_during_preparation_preserves_previous_valid_output(tmp_path: Path, monkeypatch):
    """A mid-run error must clean up staging files and keep previous valid CSV/report intact."""
    raw_dir = tmp_path / "raw"
    out_dir = tmp_path / "prepared"
    raw_dir.mkdir(parents=True, exist_ok=True)
    csv_file = raw_dir / "sample.csv"
    pd.DataFrame(
        [
            {"Destination Port": 443, "Flow Duration": 1000.0, "Label": "BENIGN"},
            {"Destination Port": 80, "Flow Duration": 90000.0, "Label": "DDoS"},
        ]
    ).to_csv(csv_file, index=False)

    valid_report = prepare_cicids_dataset([csv_file], output_dir=out_dir, chunk_size=10)
    valid_csv_bytes = Path(valid_report["prepared_dataset_path"]).read_bytes()
    valid_report_bytes = Path(valid_report["report_path"]).read_bytes()

    def failing_hash(*args, **kwargs):
        raise RuntimeError("Simulated mid-run failure")

    monkeypatch.setattr("ml.prepare_dataset.pd.util.hash_pandas_object", failing_hash)
    with pytest.raises(RuntimeError, match="Simulated mid-run failure"):
        prepare_cicids_dataset([csv_file], output_dir=out_dir, chunk_size=10)

    assert Path(valid_report["prepared_dataset_path"]).read_bytes() == valid_csv_bytes
    assert json.loads(Path(valid_report["report_path"]).read_bytes()) == json.loads(valid_report_bytes)
    leftover_tmps = list(out_dir.glob("*.tmp"))
    assert leftover_tmps == []


def test_redundant_fwd_header_length_1_excluded_and_float32_used():
    """Verify Fwd Header Length.1 is excluded from training features and float32 is returned."""
    df = pd.DataFrame(
        [
            {"Destination Port": 443, "Fwd Header Length": 20, "Fwd Header Length.1": 20, "Label": "BENIGN"},
            {"Destination Port": 443, "Fwd Header Length": 24, "Fwd Header Length.1": 24, "Label": "BENIGN"},
            {"Destination Port": 443, "Fwd Header Length": 28, "Fwd Header Length.1": 28, "Label": "BENIGN"},
            {"Destination Port": 80, "Fwd Header Length": 40, "Fwd Header Length.1": 40, "Label": "DDoS"},
            {"Destination Port": 80, "Fwd Header Length": 44, "Fwd Header Length.1": 44, "Label": "DDoS"},
            {"Destination Port": 80, "Fwd Header Length": 48, "Fwd Header Length.1": 48, "Label": "DDoS"},
        ]
    )
    prepared = preprocess_dataset(df, test_size=0.33, random_state=42)
    assert "Fwd Header Length" in prepared.feature_columns
    assert "Fwd Header Length.1" not in prepared.feature_columns
    assert prepared.X_train.dtype == np.float32
    assert prepared.X_test.dtype == np.float32
