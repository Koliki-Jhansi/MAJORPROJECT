"""Phase 5.1 Non-Destructive Integrity Audit Script.

Inspects the 38 overlapping X_train/X_test feature rows, runs a separate feature-deduplicated
held-out evaluation, and computes exact workflow timing statistics (mean, median, P95, min, max).
"""

from __future__ import annotations

import json
from pathlib import Path
import sys
import time
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import (
    accuracy_score,
    f1_score,
    precision_score,
    recall_score,
)
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

AUDIT_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = AUDIT_DIR.parents[1]
BACKEND_DIR = PROJECT_ROOT / "backend"

if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from database.connection import Base  # noqa: E402
from ml.preprocessing import load_csv_datasets_stratified, preprocess_dataset  # noqa: E402
from orchestrator.workflow import execute_and_persist_workflow  # noqa: E402


def audit_ml_leakage() -> dict[str, Any]:
    model_path = BACKEND_DIR / "trained_models" / "active_model.joblib"
    dataset_path = BACKEND_DIR / "dataset" / "prepared" / "cicids2017_prepared.csv"

    bundle = joblib.load(model_path)
    model = bundle["model"]
    label_encoder = bundle["label_encoder"]
    feature_columns = bundle["feature_columns"]
    class_labels = list(label_encoder.classes_)

    df, sampling_info = load_csv_datasets_stratified(
        [dataset_path],
        max_rows=200000,
        random_state=42,
    )
    prepared = preprocess_dataset(
        df,
        target_column=sampling_info["target_column"],
        test_size=0.2,
        random_state=42,
    )

    X_train = prepared.X_train
    X_test = prepared.X_test
    y_train = prepared.y_train
    y_test = prepared.y_test

    train_df = pd.DataFrame(X_train, columns=prepared.feature_columns)
    test_df = pd.DataFrame(X_test, columns=prepared.feature_columns)

    train_hashes = pd.util.hash_pandas_object(train_df, index=False).to_numpy()
    test_hashes = pd.util.hash_pandas_object(test_df, index=False).to_numpy()

    # Map each train hash -> set of y_train labels
    hash_to_train_labels: dict[int, set[int]] = {}
    for h, lbl in zip(train_hashes, y_train):
        hash_to_train_labels.setdefault(int(h), set()).add(int(lbl))

    identical_label_matches = 0
    conflicting_label_matches = 0
    non_overlap_indices = []
    overlap_label_pairs = []

    for idx, (h, y_true) in enumerate(zip(test_hashes, y_test)):
        h_int = int(h)
        if h_int in hash_to_train_labels:
            train_lbls = hash_to_train_labels[h_int]
            if int(y_true) in train_lbls:
                identical_label_matches += 1
            else:
                conflicting_label_matches += 1
            overlap_label_pairs.append(
                {
                    "test_label": class_labels[int(y_true)],
                    "train_labels": [class_labels[tl] for tl in sorted(train_lbls)],
                }
            )
        else:
            non_overlap_indices.append(idx)

    # Check if raw sampled df (before float32 scaling) already had identical 77-feature duplicates
    raw_77 = df[feature_columns].replace([np.inf, -np.inf], np.nan)
    raw_dup_feature_rows = int(raw_77.duplicated(keep=False).sum())

    # Separate deduplicated evaluation (excluding the 38 overlapping rows)
    X_test_dedup = X_test[non_overlap_indices]
    y_test_dedup = y_test[non_overlap_indices]
    y_pred_dedup = model.predict(X_test_dedup)

    benign_idx = class_labels.index("BENIGN")
    benign_mask = y_test_dedup == benign_idx
    benign_fp = int((y_pred_dedup[benign_mask] != benign_idx).sum())

    return {
        "total_test_rows": int(len(X_test)),
        "overlapping_test_rows": int(len(X_test) - len(non_overlap_indices)),
        "identical_label_matches": identical_label_matches,
        "conflicting_label_matches": conflicting_label_matches,
        "raw_77_feature_duplicate_rows_in_200k_sample": raw_dup_feature_rows,
        "overlap_examples": overlap_label_pairs[:10],
        "deduplicated_eval": {
            "test_rows": int(len(X_test_dedup)),
            "accuracy": round(float(accuracy_score(y_test_dedup, y_pred_dedup)), 6),
            "f1_weighted": round(float(f1_score(y_test_dedup, y_pred_dedup, average="weighted", zero_division=0)), 6),
            "f1_macro": round(float(f1_score(y_test_dedup, y_pred_dedup, average="macro", zero_division=0)), 6),
            "precision_macro": round(float(precision_score(y_test_dedup, y_pred_dedup, average="macro", zero_division=0)), 6),
            "recall_macro": round(float(recall_score(y_test_dedup, y_pred_dedup, average="macro", zero_division=0)), 6),
            "false_positive_rate": round(float(benign_fp / int(benign_mask.sum())), 6),
        },
    }


def audit_workflow_timing() -> dict[str, Any]:
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(bind=engine)
    db = TestingSessionLocal()
    try:
        dataset_path = BACKEND_DIR / "dataset" / "prepared" / "cicids2017_prepared.csv"
        bundle = joblib.load(BACKEND_DIR / "trained_models" / "active_model.joblib")
        feature_cols = bundle["feature_columns"]

        benign_rows, mal_rows = [], []
        for chunk in pd.read_csv(dataset_path, chunksize=50000):
            if len(benign_rows) < 10:
                for _, r in chunk[chunk["Label"] == "BENIGN"].head(10 - len(benign_rows)).iterrows():
                    benign_rows.append(r)
            if len(mal_rows) < 10:
                for _, r in chunk[chunk["Label"].isin(["DDoS", "PortScan", "FTP-Patator", "DoS Hulk"])].head(10 - len(mal_rows)).iterrows():
                    mal_rows.append(r)
            if len(benign_rows) >= 10 and len(mal_rows) >= 10:
                break

        all_lat = []
        benign_lat = []
        mal_lat = []
        for idx, row in enumerate(benign_rows):
            feats = {c: float(row[c]) for c in feature_cols if pd.notna(row[c])}
            t0 = time.perf_counter()
            execute_and_persist_workflow({"event_uid": f"a51-b-{idx}", "source_type": "api", "source_ip": f"192.168.2.{10+idx}", "destination_ip": "10.0.0.5", "destination_port": int(row.get("Destination Port", 443)), "protocol": "TCP", "raw_features": feats}, db=db)
            dt = (time.perf_counter() - t0) * 1000.0
            benign_lat.append(dt)
            all_lat.append(dt)
        for idx, row in enumerate(mal_rows):
            feats = {c: float(row[c]) for c in feature_cols if pd.notna(row[c])}
            t0 = time.perf_counter()
            execute_and_persist_workflow({"event_uid": f"a51-m-{idx}", "source_type": "api", "source_ip": f"203.0.114.{10+idx}", "destination_ip": "10.0.0.10", "destination_port": int(row.get("Destination Port", 80)), "protocol": "TCP", "raw_features": feats}, db=db)
            dt = (time.perf_counter() - t0) * 1000.0
            mal_lat.append(dt)
            all_lat.append(dt)

        return {
            "sample_count": len(all_lat),
            "warm_start": True,
            "cold_start_first_event_ms": round(all_lat[0], 2),
            "overall": {
                "mean_ms": round(float(np.mean(all_lat)), 2),
                "median_ms": round(float(np.median(all_lat)), 2),
                "p95_ms": round(float(np.percentile(all_lat, 95)), 2),
                "min_ms": round(float(np.min(all_lat)), 2),
                "max_ms": round(float(np.max(all_lat)), 2),
            },
            "benign_median_ms": round(float(np.median(benign_lat)), 2),
            "malicious_median_ms": round(float(np.median(mal_lat)), 2),
        }
    finally:
        db.close()
        Base.metadata.drop_all(bind=engine)


def main() -> None:
    res = {
        "ml_leakage_audit": audit_ml_leakage(),
        "workflow_timing_audit": audit_workflow_timing(),
    }
    out_path = AUDIT_DIR / "phase5_1_audit_results.json"
    out_path.write_text(json.dumps(res, indent=2), encoding="utf-8")
    print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
