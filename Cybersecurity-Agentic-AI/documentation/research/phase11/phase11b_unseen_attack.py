"""Phase 11B: Unseen Attack-Family Detection Experiment (Tuesday Excluded).

Trains an isolated 13-class XGBoost model on the 7 non-Tuesday CICIDS2017
capture-day CSVs, stores all model artifacts in
backend/trained_models/experiments/phase11b/, and evaluates binary ATTACK vs BENIGN
detection on unseen Tuesday traffic (BENIGN, FTP-Patator, SSH-Patator) with
authoritative (X, y)-consistent training-row hash exclusion.
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
import json
from pathlib import Path
import platform
import sys
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import (
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split

PROJECT_ROOT = Path(__file__).resolve().parents[3]
BACKEND_DIR = PROJECT_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from ml.prepare_dataset import normalize_cicids_label  # noqa: E402
from ml.preprocessing import load_csv_datasets_stratified  # noqa: E402
from ml.train_model import train_intrusion_model  # noqa: E402

DATASET_DIR = BACKEND_DIR / "dataset" / "MachineLearningCVE"
EXP_MODELS_DIR = BACKEND_DIR / "trained_models" / "experiments" / "phase11b"
RESULTS_DIR = PROJECT_ROOT / "documentation" / "research" / "phase11"

TUESDAY_FILENAME = "Tuesday-WorkingHours.pcap_ISCX.csv"


def _prepare_raw_feature_frame(
    df: pd.DataFrame,
    feature_columns: list[str],
    target_column: str = "Label",
) -> tuple[pd.DataFrame, pd.Series]:
    """Match preprocessing.py float64 coercion before deduplication."""
    working = df.copy()
    working.columns = [str(c).strip() for c in working.columns]

    X = working[feature_columns].copy()
    for col in feature_columns:
        X[col] = pd.to_numeric(X[col], errors="coerce")
    X = X.replace([np.inf, -np.inf], np.nan).astype(np.float64)
    y = working[target_column].astype(str).str.strip()
    return X, y


def _reconstruct_authoritative_train_hashes(
    seven_day_csvs: list[Path],
    feature_columns: list[str],
    max_rows: int = 200_000,
    test_size: float = 0.2,
    random_state: int = 42,
) -> tuple[set[int], dict[str, Any]]:
    """Reconstruct authoritative (X, y)-deduplicated X_train float64 hashes."""
    df, sampling_info = load_csv_datasets_stratified(
        seven_day_csvs,
        max_rows=max_rows,
        random_state=random_state,
    )
    target_col = sampling_info["target_column"]
    X, y = _prepare_raw_feature_frame(df, feature_columns, target_col)

    valid_mask = y.notna() & (y != "")
    X = X.loc[valid_mask].reset_index(drop=True)
    y = y.loc[valid_mask].reset_index(drop=True)

    # Authoritative (X, y) deduplication matching preprocess_dataset
    xy = X.copy()
    xy["_tmp_target_"] = y.values
    before_dedup = len(xy)
    xy_dedup = xy.drop_duplicates().reset_index(drop=True)
    duplicates_removed = before_dedup - len(xy_dedup)
    y_dedup = xy_dedup.pop("_tmp_target_").to_numpy()

    X_train_df, X_test_df, y_train_raw, y_test_raw = train_test_split(
        xy_dedup,
        y_dedup,
        test_size=test_size,
        stratify=y_dedup,
        random_state=random_state,
    )
    hashes = set(pd.util.hash_pandas_object(X_train_df, index=False).tolist())
    info = {
        "sampled_rows": int(before_dedup),
        "cleaned_rows": int(len(xy_dedup)),
        "duplicates_removed": int(duplicates_removed),
        "train_rows": int(len(X_train_df)),
        "holdout_rows": int(len(X_test_df)),
        "unique_train_hashes": int(len(hashes)),
    }
    return hashes, info


def _evaluate_binary_tuesday(
    bundle: dict[str, Any],
    X_raw: pd.DataFrame,
    y_true_norm: pd.Series,
) -> dict[str, Any]:
    """Run transform-only preprocessing and compute binary ATTACK vs BENIGN metrics."""
    feature_cols: list[str] = list(bundle["feature_columns"])
    X_aligned = X_raw[feature_cols].copy()

    X_imp = bundle["imputer"].transform(X_aligned).astype(np.float32, copy=False)
    X_scaled = bundle["scaler"].transform(X_imp).astype(np.float32, copy=False)

    y_pred_idx = bundle["model"].predict(X_scaled)
    y_pred_labels = pd.Series(
        [str(lbl) for lbl in bundle["label_encoder"].inverse_transform(y_pred_idx)],
        index=y_true_norm.index,
    )

    y_true_bin = (y_true_norm != "BENIGN").astype(int).to_numpy()
    y_pred_bin = (y_pred_labels != "BENIGN").astype(int).to_numpy()

    cm = confusion_matrix(y_true_bin, y_pred_bin, labels=[0, 1])
    tn, fp, fn, tp = (int(cm[0, 0]), int(cm[0, 1]), int(cm[1, 0]), int(cm[1, 1]))

    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    specificity = float(tn / (tn + fp)) if (tn + fp) > 0 else 0.0
    combined_attack_recall = float(tp / (tp + fn)) if (tp + fn) > 0 else 0.0
    bin_precision = float(precision_score(y_true_bin, y_pred_bin, zero_division=0))
    bin_recall = float(recall_score(y_true_bin, y_pred_bin, zero_division=0))
    bin_f1 = float(f1_score(y_true_bin, y_pred_bin, zero_division=0))

    per_class: dict[str, Any] = {}
    for cls_name in ["BENIGN", "FTP-Patator", "SSH-Patator"]:
        mask = y_true_norm == cls_name
        support = int(mask.sum())
        preds_cls = y_pred_labels.loc[mask]
        pred_benign = int((preds_cls == "BENIGN").sum())
        pred_attack = int((preds_cls != "BENIGN").sum())
        pred_breakdown = dict(
            sorted(Counter(preds_cls.tolist()).items(), key=lambda kv: (-kv[1], kv[0]))
        )
        attack_only_breakdown = {k: v for k, v in pred_breakdown.items() if k != "BENIGN"}

        entry: dict[str, Any] = {
            "support": support,
            "predicted_benign": pred_benign,
            "predicted_attack": pred_attack,
            "predicted_class_breakdown": pred_breakdown,
            "predicted_attack_class_breakdown": attack_only_breakdown,
        }
        if cls_name == "BENIGN":
            entry["fpr"] = float(pred_attack / support) if support > 0 else 0.0
            entry["specificity"] = float(pred_benign / support) if support > 0 else 0.0
            entry["errors_false_positives"] = pred_attack
        else:
            entry["attack_detection_recall"] = float(pred_attack / support) if support > 0 else 0.0
            entry["errors_missed_as_benign"] = pred_benign
        per_class[cls_name] = entry

    return {
        "total_evaluated": int(len(y_true_norm)),
        "binary_confusion_matrix_labels": ["BENIGN (0)", "ATTACK (1)"],
        "binary_confusion_matrix": [[tn, fp], [fn, tp]],
        "tn": tn,
        "fp": fp,
        "fn": fn,
        "tp": tp,
        "benign_fpr": fpr,
        "benign_specificity": specificity,
        "combined_unseen_attack_recall": combined_attack_recall,
        "binary_precision": bin_precision,
        "binary_recall": bin_recall,
        "binary_f1": bin_f1,
        "per_class": per_class,
    }


def main() -> None:
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    EXP_MODELS_DIR.mkdir(parents=True, exist_ok=True)

    all_csvs = sorted(DATASET_DIR.glob("*.csv"))
    tuesday_csv = DATASET_DIR / TUESDAY_FILENAME
    seven_day_csvs = [p for p in all_csvs if p.name != TUESDAY_FILENAME]
    assert len(seven_day_csvs) == 7, f"Expected 7 non-Tuesday CSVs, found {len(seven_day_csvs)}"
    assert tuesday_csv.exists(), f"Missing {tuesday_csv}"

    config = {
        "experiment": "Phase 11B - Unseen Attack-Family Detection (Tuesday Excluded)",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "excluded_day": TUESDAY_FILENAME,
        "excluded_attack_families": ["FTP-Patator", "SSH-Patator"],
        "training_days": [p.name for p in seven_day_csvs],
        "algorithm": "xgboost",
        "model_name": "cicids2017_xgb_phase11b_no_tuesday",
        "xgboost_params": {
            "n_estimators": 150,
            "max_depth": 8,
            "learning_rate": 0.1,
            "objective": "multi:softprob",
            "eval_metric": "mlogloss",
            "random_state": 42,
            "n_jobs": 2,
        },
        "max_rows": 200_000,
        "test_size": 0.2,
        "random_state": 42,
        "run_cv": True,
        "output_dir": str(EXP_MODELS_DIR),
        "environment": {
            "python": platform.python_version(),
            "platform": platform.platform(),
        },
    }
    (RESULTS_DIR / "phase11b_config.json").write_text(
        json.dumps(config, indent=2), encoding="utf-8"
    )

    # 1. Train isolated 13-class XGBoost model on 7 non-Tuesday CSVs
    train_result = train_intrusion_model(
        dataset_path=seven_day_csvs,
        algorithm="xgboost",
        model_name="cicids2017_xgb_phase11b_no_tuesday",
        test_size=0.2,
        max_rows=200_000,
        output_dir=EXP_MODELS_DIR,
        n_jobs=2,
        run_cv=True,
    )

    exp_bundle = joblib.load(EXP_MODELS_DIR / "active_model.joblib")
    feature_columns = list(exp_bundle["feature_columns"])
    trained_classes = [str(c) for c in exp_bundle["label_encoder"].classes_]
    assert "FTP-Patator" not in trained_classes and "SSH-Patator" not in trained_classes, (
        "Excluded Patator classes unexpectedly found in trained classes!"
    )

    # 2. Reconstruct authoritative (X, y)-deduplicated X_train hashes
    train_hashes, hash_info = _reconstruct_authoritative_train_hashes(
        seven_day_csvs,
        feature_columns=feature_columns,
        max_rows=200_000,
        test_size=0.2,
        random_state=42,
    )
    assert hash_info["cleaned_rows"] == train_result["dataset_rows"], (
        f"Cleaned rows mismatch: {hash_info['cleaned_rows']} != {train_result['dataset_rows']}"
    )
    assert hash_info["train_rows"] == sum(train_result["train_support"].values()), (
        f"Train rows mismatch: {hash_info['train_rows']} != {sum(train_result['train_support'].values())}"
    )

    # 3. Load Tuesday CSV and exclude exact X_train matches
    tue_df = pd.read_csv(tuesday_csv, low_memory=False)
    tue_df.columns = [str(c).strip() for c in tue_df.columns]
    tue_raw_rows = int(len(tue_df))
    y_tue_norm = tue_df["Label"].map(normalize_cicids_label)
    X_tue, _ = _prepare_raw_feature_frame(tue_df, feature_columns, "Label")

    tue_hashes = pd.util.hash_pandas_object(X_tue, index=False)
    in_train_mask = tue_hashes.isin(train_hashes)

    # Per-class raw counts, training exclusions, and internal duplicates
    tue_class_filtering: dict[str, Any] = {}
    for cls_name in ["BENIGN", "FTP-Patator", "SSH-Patator"]:
        cls_mask = y_tue_norm == cls_name
        cls_raw = int(cls_mask.sum())
        cls_excl = int((cls_mask & in_train_mask).sum())
        cls_elig_mask = cls_mask & ~in_train_mask
        cls_elig_count = int(cls_elig_mask.sum())
        cls_elig_uniq = int(X_tue.loc[cls_elig_mask].drop_duplicates().shape[0])
        tue_class_filtering[cls_name] = {
            "raw_rows": cls_raw,
            "excluded_matching_x_train": cls_excl,
            "eligible_rows": cls_elig_count,
            "unique_eligible_rows": cls_elig_uniq,
            "internal_duplicates_within_eligible": cls_elig_count - cls_elig_uniq,
        }

    elig_mask = ~in_train_mask
    X_tue_elig = X_tue.loc[elig_mask].reset_index(drop=True)
    y_tue_elig = y_tue_norm.loc[elig_mask].reset_index(drop=True)

    # Unique eligible rows (deduplicated on (X, y) so any cross-label collisions are preserved)
    xy_elig = X_tue_elig.copy()
    xy_elig["_lbl_"] = y_tue_elig.values
    uniq_elig_mask = ~xy_elig.duplicated(keep="first")
    X_tue_uniq = X_tue_elig.loc[uniq_elig_mask].reset_index(drop=True)
    y_tue_uniq = y_tue_elig.loc[uniq_elig_mask].reset_index(drop=True)

    # 4. Binary ATTACK vs BENIGN evaluation on all eligible and unique eligible rows
    eval_all = _evaluate_binary_tuesday(exp_bundle, X_tue_elig, y_tue_elig)
    eval_unique = _evaluate_binary_tuesday(exp_bundle, X_tue_uniq, y_tue_uniq)

    results = {
        "config": config,
        "seven_day_training_summary": {
            "artifact_path": train_result["artifact_path"],
            "trained_classes": trained_classes,
            "num_classes": len(trained_classes),
            "raw_rows": train_result["raw_rows"],
            "dataset_rows": train_result["dataset_rows"],
            "duplicates_removed": train_result["duplicates_removed"],
            "feature_count": train_result["feature_count"],
            "sampling_info": train_result["sampling_info"],
            "class_distribution": train_result["class_distribution"],
            "train_support": train_result["train_support"],
            "test_support": train_result["test_support"],
            "seven_day_holdout_metrics": train_result["metrics"],
            "seven_day_grouped_evaluation": train_result["grouped_evaluation"],
            "seven_day_cross_validation": train_result["cross_validation"],
        },
        "authoritative_train_hash_reconstruction": hash_info,
        "tuesday_filtering": {
            "tuesday_raw_rows": tue_raw_rows,
            "total_excluded_matching_x_train": int(in_train_mask.sum()),
            "total_eligible_rows": int(len(X_tue_elig)),
            "total_unique_eligible_rows": int(len(X_tue_uniq)),
            "total_internal_duplicates_within_eligible": int(len(X_tue_elig) - len(X_tue_uniq)),
            "per_class": tue_class_filtering,
        },
        "tuesday_binary_evaluation_all_eligible": eval_all,
        "tuesday_binary_evaluation_unique_eligible": eval_unique,
    }

    out_path = RESULTS_DIR / "phase11b_results.json"
    out_path.write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(f"Saved Phase 11B results to: {out_path}")
    print(json.dumps({
        "tuesday_filtering": results["tuesday_filtering"],
        "tuesday_binary_evaluation_all_eligible": results["tuesday_binary_evaluation_all_eligible"],
        "tuesday_binary_evaluation_unique_eligible": results["tuesday_binary_evaluation_unique_eligible"],
    }, indent=2))


if __name__ == "__main__":
    main()
