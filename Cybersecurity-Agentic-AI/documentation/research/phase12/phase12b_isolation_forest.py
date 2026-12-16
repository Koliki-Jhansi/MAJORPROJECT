"""Phase 12B: Controlled BENIGN-Only Isolation Forest Unseen Attack Detection Experiment.

Trains a BENIGN-only Isolation Forest sidecar on the 7 non-Tuesday CICIDS2017
CSVs, calibrates thresholds strictly on a held-out 7-day BENIGN validation split,
and evaluates unseen FTP-Patator and SSH-Patator detection on Tuesday alongside
the frozen Phase 11B 13-class XGBoost classifier.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import platform
import sys
import time
import tracemalloc
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.impute import SimpleImputer
from sklearn.metrics import (
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler

PROJECT_ROOT = Path(__file__).resolve().parents[3]
BACKEND_DIR = PROJECT_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from ml.prepare_dataset import normalize_cicids_label  # noqa: E402
from ml.preprocessing import load_csv_datasets_stratified  # noqa: E402

DATASET_DIR = BACKEND_DIR / "dataset" / "MachineLearningCVE"
PHASE11B_MODEL_PATH = (
    BACKEND_DIR
    / "trained_models"
    / "experiments"
    / "phase11b"
    / "cicids2017_xgb_phase11b_no_tuesday_20261205T094734Z.joblib"
)
EXP_MODELS_DIR = BACKEND_DIR / "trained_models" / "experiments" / "phase12b"
RESULTS_DIR = PROJECT_ROOT / "documentation" / "research" / "phase12"
TUESDAY_FILENAME = "Tuesday-WorkingHours.pcap_ISCX.csv"


def _score_summary(scores: np.ndarray) -> dict[str, float]:
    """Summarize continuous anomaly scores (-decision_function)."""
    return {
        "count": int(len(scores)),
        "mean": float(np.mean(scores)),
        "std": float(np.std(scores)),
        "min": float(np.min(scores)),
        "p05": float(np.percentile(scores, 5)),
        "p25": float(np.percentile(scores, 25)),
        "median": float(np.median(scores)),
        "p75": float(np.percentile(scores, 75)),
        "p95": float(np.percentile(scores, 95)),
        "p99": float(np.percentile(scores, 99)),
        "p99_5": float(np.percentile(scores, 99.5)),
        "p99_9": float(np.percentile(scores, 99.9)),
        "max": float(np.max(scores)),
    }


def _binary_metrics(
    y_true_norm: pd.Series,
    y_pred_bin: np.ndarray,
) -> dict[str, Any]:
    """Compute binary ATTACK vs BENIGN metrics and per-class Tuesday breakdown."""
    y_true_bin = (y_true_norm != "BENIGN").astype(int).to_numpy()
    cm = confusion_matrix(y_true_bin, y_pred_bin, labels=[0, 1])
    tn, fp, fn, tp = (int(cm[0, 0]), int(cm[0, 1]), int(cm[1, 0]), int(cm[1, 1]))

    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    specificity = float(tn / (tn + fp)) if (tn + fp) > 0 else 0.0
    attack_recall = float(tp / (tp + fn)) if (tp + fn) > 0 else 0.0
    prec = float(precision_score(y_true_bin, y_pred_bin, zero_division=0))
    rec = float(recall_score(y_true_bin, y_pred_bin, zero_division=0))
    f1 = float(f1_score(y_true_bin, y_pred_bin, zero_division=0))

    per_class: dict[str, Any] = {}
    for cls_name in ["BENIGN", "FTP-Patator", "SSH-Patator"]:
        mask = (y_true_norm == cls_name).to_numpy()
        sup = int(mask.sum())
        pred_pos = int(y_pred_bin[mask].sum())
        pred_neg = sup - pred_pos
        if cls_name == "BENIGN":
            per_class[cls_name] = {
                "support": sup,
                "predicted_benign": pred_neg,
                "flagged_advisory_fp": pred_pos,
                "fpr": float(pred_pos / sup) if sup > 0 else 0.0,
                "specificity": float(pred_neg / sup) if sup > 0 else 0.0,
            }
        else:
            per_class[cls_name] = {
                "support": sup,
                "detected_attack_tp": pred_pos,
                "missed_as_benign_fn": pred_neg,
                "attack_detection_recall": float(pred_pos / sup) if sup > 0 else 0.0,
            }

    return {
        "total_evaluated": int(len(y_true_norm)),
        "confusion_matrix_labels": ["BENIGN (0)", "ATTACK (1)"],
        "confusion_matrix": [[tn, fp], [fn, tp]],
        "tn": tn,
        "fp": fp,
        "fn": fn,
        "tp": tp,
        "benign_fpr": fpr,
        "benign_specificity": specificity,
        "combined_attack_recall": attack_recall,
        "precision": prec,
        "recall": rec,
        "f1": f1,
        "benign_flagged_for_advisory_review": fp,
        "attacks_missed": fn,
        "per_class": per_class,
    }


def main() -> None:
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    EXP_MODELS_DIR.mkdir(parents=True, exist_ok=True)

    tracemalloc.start()

    # Load frozen Phase 11B XGBoost model to inherit exact 77-feature schema & compare fairly
    t0_load_xgb = time.perf_counter()
    xgb_bundle = joblib.load(PHASE11B_MODEL_PATH)
    xgb_load_sec = time.perf_counter() - t0_load_xgb
    feature_columns: list[str] = list(xgb_bundle["feature_columns"])

    all_csvs = sorted(DATASET_DIR.glob("*.csv"))
    tuesday_csv = DATASET_DIR / TUESDAY_FILENAME
    seven_day_csvs = [p for p in all_csvs if p.name != TUESDAY_FILENAME]
    assert len(seven_day_csvs) == 7

    if_params = {
        "n_estimators": 200,
        "max_samples": 256,
        "contamination": "auto",
        "max_features": 1.0,
        "bootstrap": False,
        "n_jobs": 2,
        "random_state": 42,
    }

    config = {
        "experiment": "Phase 12B - Controlled BENIGN-Only Isolation Forest Unseen Attack Detection",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "excluded_day": TUESDAY_FILENAME,
        "training_days": [p.name for p in seven_day_csvs],
        "sampling": {"max_rows": 200_000, "test_size": 0.2, "random_state": 42},
        "feature_count": len(feature_columns),
        "isolation_forest_params": if_params,
        "score_orientation": "anomaly_score = -decision_function(X); higher = more anomalous",
        "target_validation_fprs": [0.001, 0.005, 0.01],
        "phase11b_reference_model": str(PHASE11B_MODEL_PATH),
        "output_dir": str(EXP_MODELS_DIR),
        "environment": {
            "python": platform.python_version(),
            "platform": platform.platform(),
        },
    }
    (RESULTS_DIR / "phase12b_config.json").write_text(
        json.dumps(config, indent=2), encoding="utf-8"
    )

    # 1. Reconstruct authoritative 7-day dataset & split (identical to Phase 11B)
    df7, samp7 = load_csv_datasets_stratified(
        seven_day_csvs, max_rows=200_000, random_state=42
    )
    df7.columns = [str(c).strip() for c in df7.columns]
    X7 = (
        df7[feature_columns]
        .apply(pd.to_numeric, errors="coerce")
        .replace([np.inf, -np.inf], np.nan)
        .astype(np.float64)
    )
    y7 = df7[samp7["target_column"]].astype(str).str.strip()
    valid_mask = y7.notna() & (y7 != "")
    X7 = X7.loc[valid_mask].reset_index(drop=True)
    y7 = y7.loc[valid_mask].reset_index(drop=True)

    xy7 = X7.copy()
    xy7["_y_"] = y7.values
    xy7_dedup = xy7.drop_duplicates().reset_index(drop=True)
    y7_dedup = xy7_dedup.pop("_y_").to_numpy()

    X7_tr_df, X7_val_df, y7_tr, y7_val = train_test_split(
        xy7_dedup, y7_dedup, test_size=0.2, stratify=y7_dedup, random_state=42
    )

    # BENIGN-only partitions
    tr_benign_mask = y7_tr == "BENIGN"
    val_benign_mask = y7_val == "BENIGN"
    X_if_train_df = X7_tr_df.loc[tr_benign_mask].reset_index(drop=True)
    X_if_val_df = X7_val_df.loc[val_benign_mask].reset_index(drop=True)

    # 2. Fit imputer, scaler, and Isolation Forest ONLY on BENIGN training split
    t0_train = time.perf_counter()
    if_imputer = SimpleImputer(strategy="median")
    X_if_train_imp = if_imputer.fit_transform(X_if_train_df).astype(np.float32, copy=False)
    if_scaler = StandardScaler()
    X_if_train_scaled = if_scaler.fit_transform(X_if_train_imp).astype(np.float32, copy=False)

    if_model = IsolationForest(**if_params)
    if_model.fit(X_if_train_scaled)
    train_time_sec = time.perf_counter() - t0_train

    # 3. Calibrate thresholds strictly on separate BENIGN validation split
    t0_val = time.perf_counter()
    X_if_val_imp = if_imputer.transform(X_if_val_df).astype(np.float32, copy=False)
    X_if_val_scaled = if_scaler.transform(X_if_val_imp).astype(np.float32, copy=False)
    val_scores = -if_model.decision_function(X_if_val_scaled)
    val_scoring_time_sec = time.perf_counter() - t0_val

    calibrated_thresholds: dict[str, Any] = {}
    for target_fpr in [0.001, 0.005, 0.01]:
        label_key = f"fpr_{target_fpr * 100:.1f}pct"
        thresh = float(np.quantile(val_scores, 1.0 - target_fpr))
        actual_preds = val_scores > thresh
        actual_fpr = float(actual_preds.mean())
        ties_at_thresh = int(np.sum(val_scores == thresh))
        calibrated_thresholds[label_key] = {
            "target_val_fpr": target_fpr,
            "quantile": 1.0 - target_fpr,
            "score_threshold_gt": thresh,
            "actual_val_fpr": actual_fpr,
            "val_flagged_count": int(actual_preds.sum()),
            "val_total": int(len(val_scores)),
            "ties_at_threshold": ties_at_thresh,
        }

    # Save Isolation Forest bundle in isolated phase12b directory
    if_bundle_path = EXP_MODELS_DIR / "isolation_forest_phase12b.joblib"
    if_metadata = {
        "model_name": "cicids2017_if_phase12b_no_tuesday_benign",
        "trained_at_utc": datetime.now(timezone.utc).isoformat(),
        "if_params": if_params,
        "train_benign_rows": int(len(X_if_train_df)),
        "val_benign_rows": int(len(X_if_val_df)),
        "calibrated_thresholds": calibrated_thresholds,
        "train_time_sec": round(train_time_sec, 4),
    }
    joblib.dump(
        {
            "model": if_model,
            "imputer": if_imputer,
            "scaler": if_scaler,
            "feature_columns": feature_columns,
            "thresholds": calibrated_thresholds,
            "metadata": if_metadata,
        },
        if_bundle_path,
    )
    (EXP_MODELS_DIR / "phase12b_training_metadata.json").write_text(
        json.dumps(if_metadata, indent=2), encoding="utf-8"
    )
    artifact_size_bytes = int(if_bundle_path.stat().st_size)

    # Measure reload time separately from inference time
    t0_reload_if = time.perf_counter()
    loaded_if_bundle = joblib.load(if_bundle_path)
    if_load_sec = time.perf_counter() - t0_reload_if

    # 4. Prepare Tuesday evaluation set with exact X_train hash exclusion
    if_train_hashes = set(pd.util.hash_pandas_object(X_if_train_df, index=False).tolist())
    xgb_train_hashes = set(pd.util.hash_pandas_object(X7_tr_df, index=False).tolist())

    tue_df = pd.read_csv(tuesday_csv, low_memory=False)
    tue_df.columns = [str(c).strip() for c in tue_df.columns]
    X_tue = (
        tue_df[feature_columns]
        .apply(pd.to_numeric, errors="coerce")
        .replace([np.inf, -np.inf], np.nan)
        .astype(np.float64)
    )
    y_tue_norm = tue_df["Label"].map(normalize_cicids_label)
    tue_hashes = pd.util.hash_pandas_object(X_tue, index=False)

    in_if_train = tue_hashes.isin(if_train_hashes)
    in_xgb_train = tue_hashes.isin(xgb_train_hashes)
    in_either_train = in_if_train | in_xgb_train

    tue_filtering_per_class: dict[str, Any] = {}
    for cls_name in ["BENIGN", "FTP-Patator", "SSH-Patator"]:
        cls_mask = y_tue_norm == cls_name
        elig_cls_mask = cls_mask & ~in_either_train
        elig_n = int(elig_cls_mask.sum())
        uniq_n = int(X_tue.loc[elig_cls_mask].drop_duplicates().shape[0])
        tue_filtering_per_class[cls_name] = {
            "raw_rows": int(cls_mask.sum()),
            "excluded_if_train": int((cls_mask & in_if_train).sum()),
            "excluded_xgb_train": int((cls_mask & in_xgb_train).sum()),
            "excluded_union": int((cls_mask & in_either_train).sum()),
            "eligible_rows": elig_n,
            "unique_eligible_rows": uniq_n,
            "internal_duplicates_within_eligible": elig_n - uniq_n,
        }

    elig_mask = ~in_either_train
    X_tue_elig = X_tue.loc[elig_mask].reset_index(drop=True)
    y_tue_elig = y_tue_norm.loc[elig_mask].reset_index(drop=True)

    xy_tue_elig = X_tue_elig.copy()
    xy_tue_elig["_y_"] = y_tue_elig.values
    uniq_mask = (~xy_tue_elig.duplicated(keep="first")).to_numpy()
    y_tue_uniq = y_tue_elig.loc[uniq_mask].reset_index(drop=True)

    # 5. Run Tuesday inference (timed separately from model loading)
    t0_if_inf = time.perf_counter()
    X_tue_if_imp = loaded_if_bundle["imputer"].transform(X_tue_elig).astype(np.float32, copy=False)
    X_tue_if_scaled = loaded_if_bundle["scaler"].transform(X_tue_if_imp).astype(np.float32, copy=False)
    tue_if_scores_all = -loaded_if_bundle["model"].decision_function(X_tue_if_scaled)
    if_tuesday_inf_sec = time.perf_counter() - t0_if_inf
    tue_if_scores_uniq = tue_if_scores_all[uniq_mask]

    t0_xgb_inf = time.perf_counter()
    X_tue_xgb_imp = xgb_bundle["imputer"].transform(X_tue_elig).astype(np.float32, copy=False)
    X_tue_xgb_scaled = xgb_bundle["scaler"].transform(X_tue_xgb_imp).astype(np.float32, copy=False)
    xgb_pred_idx = xgb_bundle["model"].predict(X_tue_xgb_scaled)
    xgb_pred_labels = np.array(
        [str(c) for c in xgb_bundle["label_encoder"].inverse_transform(xgb_pred_idx)]
    )
    xgb_pred_bin_all = (xgb_pred_labels != "BENIGN").astype(int)
    xgb_tuesday_inf_sec = time.perf_counter() - t0_xgb_inf
    xgb_pred_bin_uniq = xgb_pred_bin_all[uniq_mask]

    # 6. Compute threshold-free ranking metrics (ROC-AUC, PR-AUC) & score distributions
    def _eval_subset(
        y_norm: pd.Series,
        if_scores: np.ndarray,
        xgb_bin: np.ndarray,
    ) -> dict[str, Any]:
        y_bin = (y_norm != "BENIGN").astype(int).to_numpy()
        roc_auc = float(roc_auc_score(y_bin, if_scores))
        pr_auc = float(average_precision_score(y_bin, if_scores))
        xgb_metrics = _binary_metrics(y_norm, xgb_bin)

        score_dists = {
            cls_name: _score_summary(if_scores[(y_norm == cls_name).to_numpy()])
            for cls_name in ["BENIGN", "FTP-Patator", "SSH-Patator"]
        }

        if_by_thresh: dict[str, Any] = {}
        hybrid_by_thresh: dict[str, Any] = {}
        for key, tinfo in calibrated_thresholds.items():
            thr = tinfo["score_threshold_gt"]
            if_bin = (if_scores > thr).astype(int)
            if_m = _binary_metrics(y_norm, if_bin)

            # Attacks detected by IF that were missed by XGBoost
            atk_mask = y_bin == 1
            if_only_atk = int(np.sum(atk_mask & (if_bin == 1) & (xgb_bin == 0)))
            xgb_only_atk = int(np.sum(atk_mask & (if_bin == 0) & (xgb_bin == 1)))
            both_atk = int(np.sum(atk_mask & (if_bin == 1) & (xgb_bin == 1)))
            if_m["attacks_detected_missed_by_xgb"] = if_only_atk
            if_m["attacks_detected_by_both"] = both_atk
            if_m["attacks_detected_only_by_xgb"] = xgb_only_atk
            if_m["recall_delta_vs_xgb"] = float(
                if_m["combined_attack_recall"] - xgb_metrics["combined_attack_recall"]
            )
            if_m["additional_benign_fp_vs_xgb"] = int(if_m["fp"] - xgb_metrics["fp"])
            if_by_thresh[key] = if_m

            hybrid_bin = ((xgb_bin == 1) | (if_bin == 1)).astype(int)
            hyb_m = _binary_metrics(y_norm, hybrid_bin)
            hyb_m["recall_delta_vs_xgb"] = float(
                hyb_m["combined_attack_recall"] - xgb_metrics["combined_attack_recall"]
            )
            hyb_m["additional_benign_fp_vs_xgb"] = int(hyb_m["fp"] - xgb_metrics["fp"])
            hybrid_by_thresh[key] = hyb_m

        return {
            "roc_auc_if_score": roc_auc,
            "pr_auc_if_score": pr_auc,
            "score_distributions": score_dists,
            "phase11b_xgboost_baseline": xgb_metrics,
            "isolation_forest_by_threshold": if_by_thresh,
            "hybrid_xgb_or_if_by_threshold": hybrid_by_thresh,
        }

    eval_all = _eval_subset(y_tue_elig, tue_if_scores_all, xgb_pred_bin_all)
    eval_uniq = _eval_subset(y_tue_uniq, tue_if_scores_uniq, xgb_pred_bin_uniq)

    current_mem_bytes, peak_mem_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    runtime = {
        "training_time_sec": round(train_time_sec, 4),
        "validation_scoring_time_sec": round(val_scoring_time_sec, 4),
        "if_model_load_time_sec": round(if_load_sec, 4),
        "xgb_model_load_time_sec": round(xgb_load_sec, 4),
        "tuesday_if_inference_time_sec": round(if_tuesday_inf_sec, 4),
        "tuesday_if_mean_latency_ms_per_row": round(
            (if_tuesday_inf_sec * 1000.0) / len(X_tue_elig), 6
        ),
        "tuesday_xgb_inference_time_sec": round(xgb_tuesday_inf_sec, 4),
        "peak_traced_python_memory_mb": round(peak_mem_bytes / (1024.0 * 1024.0), 2),
        "if_artifact_size_bytes": artifact_size_bytes,
        "if_artifact_size_mb": round(artifact_size_bytes / (1024.0 * 1024.0), 3),
    }

    results = {
        "config": config,
        "dataset_and_split": {
            "seven_day_sampled_rows": int(len(X7)),
            "seven_day_cleaned_rows": int(len(xy7_dedup)),
            "seven_day_train_all_rows": int(len(X7_tr_df)),
            "seven_day_val_all_rows": int(len(X7_val_df)),
            "if_train_benign_only_rows": int(len(X_if_train_df)),
            "if_val_benign_only_rows": int(len(X_if_val_df)),
            "unique_if_train_hashes": int(len(if_train_hashes)),
            "unique_xgb_train_hashes": int(len(xgb_train_hashes)),
        },
        "validation_calibration": {
            "val_score_summary": _score_summary(val_scores),
            "thresholds": calibrated_thresholds,
        },
        "tuesday_filtering": {
            "raw_rows": int(len(tue_df)),
            "excluded_if_train": int(in_if_train.sum()),
            "excluded_xgb_train": int(in_xgb_train.sum()),
            "excluded_union": int(in_either_train.sum()),
            "eligible_rows": int(len(X_tue_elig)),
            "unique_eligible_rows": int(len(y_tue_uniq)),
            "internal_duplicates_within_eligible": int(len(X_tue_elig) - len(y_tue_uniq)),
            "per_class": tue_filtering_per_class,
        },
        "tuesday_evaluation_all_eligible": eval_all,
        "tuesday_evaluation_unique_eligible": eval_uniq,
        "runtime_and_resources": runtime,
    }

    out_path = RESULTS_DIR / "phase12b_results.json"
    out_path.write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(f"Saved Phase 12B results to: {out_path}")
    print(json.dumps({
        "validation_thresholds": calibrated_thresholds,
        "tuesday_filtering": results["tuesday_filtering"],
        "roc_auc_all": eval_all["roc_auc_if_score"],
        "pr_auc_all": eval_all["pr_auc_if_score"],
        "roc_auc_uniq": eval_uniq["roc_auc_if_score"],
        "pr_auc_uniq": eval_uniq["pr_auc_if_score"],
        "runtime_and_resources": runtime,
    }, indent=2))


if __name__ == "__main__":
    main()
