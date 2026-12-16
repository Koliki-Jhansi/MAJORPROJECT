"""Tests for rare-class preservation, grouped evaluation, leak-free CV, and metric consistency."""

import sys
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from ml.evaluate import (  # noqa: E402
    evaluate_grouped_predictions,
    evaluate_predictions,
    run_stratified_cross_validation,
)
from ml.preprocessing import load_csv_datasets_stratified, preprocess_dataset  # noqa: E402
from ml.train_model import train_intrusion_model  # noqa: E402


def test_macro_f1_matches_classification_report_with_zero_support_classes():
    """macro_f1 must match per_class_report['macro avg']['f1-score'] even when support==0."""
    class_labels = ["BENIGN", "DDoS", "Heartbleed", "SQLi"]
    y_true = np.array([0, 0, 0, 1, 1, 1])
    y_pred = np.array([0, 0, 1, 1, 1, 1])

    metrics = evaluate_predictions(y_true, y_pred, class_labels)
    report_macro_f1 = round(metrics["per_class_report"]["macro avg"]["f1-score"], 6)

    assert metrics["macro_f1"] == report_macro_f1
    assert metrics["zero_support_classes"] == ["Heartbleed", "SQLi"]
    assert metrics["per_class_report"]["Heartbleed"]["support"] == 0.0
    assert metrics["per_class_report"]["SQLi"]["support"] == 0.0


def test_confusion_matrix_shape_and_label_support_consistency():
    """Confusion matrix rows must align 1:1 with class_labels and per-class support."""
    class_labels = ["BENIGN", "Bot", "DDoS", "PortScan"]
    y_true = np.array([0, 0, 1, 2, 2, 2, 3])
    y_pred = np.array([0, 1, 1, 2, 0, 2, 3])

    metrics = evaluate_predictions(y_true, y_pred, class_labels)
    cm = metrics["confusion_matrix"]

    assert len(cm) == len(class_labels)
    assert all(len(row) == len(class_labels) for row in cm)
    assert metrics["zero_support_classes"] == []

    for idx, label in enumerate(class_labels):
        assert sum(cm[idx]) == int(metrics["per_class_report"][label]["support"])


def test_rare_class_full_preservation_without_replacement_or_duplicates(tmp_path: Path):
    """Classes with <50 real records must be 100% preserved without replacement or duplicates."""
    csv_path = tmp_path / "rare_cicids.csv"
    rows = []
    for i in range(400):
        rows.append({"f1": float(i), "f2": float(i * 1.5), "Label": "BENIGN"})
    for i in range(100):
        rows.append({"f1": float(1000 + i), "f2": float(2000 + i), "Label": "DDoS"})
    for i in range(11):
        rows.append({"f1": float(5000 + i), "f2": float(6000 + i), "Label": "Heartbleed"})
    for i in range(21):
        rows.append({"f1": float(7000 + i), "f2": float(8000 + i), "Label": "Web Attack - Sql Injection"})
    for i in range(36):
        rows.append({"f1": float(9000 + i), "f2": float(10000 + i), "Label": "Infiltration"})

    pd.DataFrame(rows).to_csv(csv_path, index=False)

    sampled_df, info = load_csv_datasets_stratified(csv_path, max_rows=150, chunk_size=120)
    assert info["sampled"] is True
    assert info["sampling_strategy"] == "stratified_without_replacement_rare_preserved"
    assert len(sampled_df.drop_duplicates()) == len(sampled_df)

    counts = sampled_df["Label"].value_counts().to_dict()
    assert counts["Heartbleed"] == 11
    assert counts["Web Attack - Sql Injection"] == 21
    assert counts["Infiltration"] == 36
    assert info["original_class_counts"]["Heartbleed"] == 11
    assert info["sampled_class_counts"]["Heartbleed"] == 11

    prepared = preprocess_dataset(sampled_df, test_size=0.2, random_state=42)
    assert prepared.train_support["Heartbleed"] + prepared.test_support["Heartbleed"] == 11
    assert prepared.test_support["Heartbleed"] >= 2
    assert prepared.test_support["Web Attack - Sql Injection"] >= 4
    assert prepared.test_support["Infiltration"] >= 7


def test_grouped_web_attack_evaluation_and_cross_validation_leakage_prevention(tmp_path: Path):
    """Verify grouped Web Attack rollup, 5-fold CV mean/std, warnings, and per-fold fitting."""
    rows = []
    for i in range(30):
        rows.append({"f1": float(i), "f2": float(i * 2), "Label": "BENIGN"})
    for i in range(12):
        rows.append({"f1": float(100 + i), "f2": float(200 + i), "Label": "Web Attack - Brute Force"})
    for i in range(10):
        rows.append({"f1": float(300 + i), "f2": float(400 + i), "Label": "Web Attack - XSS"})
    for i in range(3):
        rows.append({"f1": float(500 + i), "f2": float(600 + i), "Label": "Web Attack - Sql Injection"})

    df = pd.DataFrame(rows)
    csv_path = tmp_path / "web_attacks.csv"
    df.to_csv(csv_path, index=False)

    # 1. Grouped evaluation collapses all 3 Web Attack subtypes into 'Web Attack'
    class_labels = [
        "BENIGN",
        "Web Attack - Brute Force",
        "Web Attack - Sql Injection",
        "Web Attack - XSS",
    ]
    y_true = np.array([0, 0, 1, 2, 3])
    y_pred = np.array([0, 0, 1, 3, 3])  # SQLi predicted as XSS -> still 'Web Attack' when grouped!
    grouped = evaluate_grouped_predictions(y_true, y_pred, class_labels)
    assert grouped["class_labels"] == ["Normal", "Web Attack"]
    assert grouped["accuracy"] == 1.0
    assert grouped["class_mapping"]["Web Attack - Sql Injection"] == "Web Attack"
    assert grouped["class_mapping"]["Web Attack - XSS"] == "Web Attack"
    assert grouped["class_mapping"]["Web Attack - Brute Force"] == "Web Attack"

    # 2. 5-fold CV runs cleanly, fits per fold, and warns about class with <5 records
    cv_res = run_stratified_cross_validation(
        df=df,
        feature_columns=["f1", "f2"],
        target_column="Label",
        classifier_factory=lambda _n: RandomForestClassifier(n_estimators=10, random_state=42),
        n_splits=5,
    )
    assert cv_res["executed"] is True
    assert cv_res["leakage_free_per_fold_preprocessing"] is True
    assert "Web Attack - Sql Injection" in cv_res["insufficient_classes"]
    assert cv_res["warnings"]
    assert "mean" in cv_res["summary"]["macro_f1"]
    assert "std" in cv_res["summary"]["macro_f1"]
    assert sum(cv_res["per_class_support_across_folds"]["Web Attack - Sql Injection"]) == 3

    # 3. train_intrusion_model saves train/test support, grouped_evaluation, and cross_validation
    models_dir = tmp_path / "models"
    result = train_intrusion_model(
        dataset_path=csv_path,
        algorithm="random_forest",
        output_dir=models_dir,
        run_cv=True,
    )
    assert "train_support" in result
    assert "test_support" in result
    assert result["grouped_evaluation"]["class_labels"] == ["Normal", "Web Attack"]
    assert result["cross_validation"]["executed"] is True


def test_float32_rounding_does_not_discard_distinct_float64_records(tmp_path: Path):
    """Distinct float64 rows must be preserved across deduplication, then cast to float32 after split."""
    rows = []
    # Two genuinely distinct float64 BENIGN rows that would collide if cast to float32 too early
    rows.append({"f1": 123456.78901234, "f2": 10.0, "Label": "BENIGN"})
    rows.append({"f1": 123456.78901235, "f2": 10.0, "Label": "BENIGN"})
    # One genuine exact full-row duplicate in original float64 precision
    rows.append({"f1": 200.0, "f2": 2.0, "Label": "BENIGN"})
    rows.append({"f1": 200.0, "f2": 2.0, "Label": "BENIGN"})
    for i in range(1, 10):
        rows.append({"f1": float(i * 100), "f2": float(i + 1), "Label": "BENIGN"})
    for i in range(10):
        rows.append({"f1": float(5000 + i * 100), "f2": float(50 + i), "Label": "DDoS"})

    csv_path = tmp_path / "f32_precision.csv"
    pd.DataFrame(rows).to_csv(csv_path, index=False)

    # Sampling without replacement preserves all 23 rows (including both distinct float64 rows)
    sampled_df, _ = load_csv_datasets_stratified(csv_path, max_rows=23, chunk_size=100)
    prep = preprocess_dataset(sampled_df, test_size=0.25, random_state=42)

    # Only the 1 genuine exact float64 duplicate is removed; distinct float64 rows are kept
    assert prep.duplicates_removed == 1
    assert prep.total_rows_cleaned == 22
    assert prep.X_train.dtype == np.float32
    assert prep.X_test.dtype == np.float32
    assert prep.train_support["BENIGN"] + prep.test_support["BENIGN"] == 12
