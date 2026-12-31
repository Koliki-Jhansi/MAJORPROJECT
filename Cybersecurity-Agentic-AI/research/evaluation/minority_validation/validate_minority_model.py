"""Task 1: Independent & Fair Validation of Minority-Class Model vs Active Model.

- Saves experimental model to backend/trained_models/experiments/rep_minority_model.joblib
  (never touches active_model.joblib or PostgreSQL).
- Uses validation split for early stopping (never selects/tunes on test data).
- Audits duplicate overlaps across train, val, and test splits.
- Verifies all 77 features and 15 class mappings.
- Evaluates both models on:
  1. Untouched deduplicated holdout test split.
  2. All 8 independent CICIDS2017 capture-day CSV files.
- Reports Accuracy, Macro P/R/F1, Weighted F1, BENIGN FPR + 95% Wilson CI,
  and per-class metrics + support + 95% Wilson CI for XSS, SQLi, Brute Force,
  Infiltration, and Heartbleed.
"""

from __future__ import annotations

import gc
import json
import math
from pathlib import Path
import sys
import time
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.impute import SimpleImputer
from sklearn.metrics import accuracy_score, classification_report, precision_recall_fscore_support
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder, StandardScaler
from xgboost import XGBClassifier

ROOT_DIR = Path(r"C:\Users\kolik\OneDrive\Documents\Major\Cybersecurity-Agentic-AI")
BACKEND_DIR = ROOT_DIR / "backend"
sys.path.insert(0, str(BACKEND_DIR))

from ml.predict import load_trained_bundle

OUT_DIR = ROOT_DIR / "research" / "evaluation" / "minority_validation"
OUT_DIR.mkdir(parents=True, exist_ok=True)
EXP_MODEL_PATH = BACKEND_DIR / "trained_models" / "experiments" / "rep_minority_model.joblib"
EXP_MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
PREPARED_CSV = BACKEND_DIR / "dataset" / "prepared" / "cicids2017_prepared.csv"
RAW_CVE_DIR = BACKEND_DIR / "dataset" / "MachineLearningCVE"

WEAK_CLASSES = [
    "Web Attack - XSS",
    "Web Attack - Sql Injection",
    "Web Attack - Brute Force",
    "Infiltration",
    "Heartbleed",
]


def wilson_ci(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    """Return 95% Wilson score confidence interval for k successes out of n trials."""
    if n <= 0:
        return (0.0, 0.0)
    p = k / n
    denom = 1.0 + (z * z) / n
    center = (p + (z * z) / (2.0 * n)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * n)) / n)) / denom
    return (round(max(0.0, center - half), 6), round(min(1.0, center + half), 6))


def row_hash_set(df_or_arr: pd.DataFrame | np.ndarray) -> set[bytes]:
    arr = df_or_arr.to_numpy(dtype=np.float32) if isinstance(df_or_arr, pd.DataFrame) else np.asarray(df_or_arr, dtype=np.float32)
    arr_c = np.ascontiguousarray(arr)
    return {r.tobytes() for r in arr_c}


def compute_metrics(yt: np.ndarray, yp: np.ndarray, class_names: list[str], benign_idx: int) -> dict[str, Any]:
    acc = float(accuracy_score(yt, yp))
    acc_k = int(np.sum(yt == yp))
    acc_ci = wilson_ci(acc_k, len(yt))
    mp, mr, mf1, _ = precision_recall_fscore_support(yt, yp, average="macro", zero_division=0)
    _, _, wf1, _ = precision_recall_fscore_support(yt, yp, average="weighted", zero_division=0)

    b_mask = yt == benign_idx
    b_total = int(np.sum(b_mask))
    b_fp = int(np.sum((yp != benign_idx) & b_mask))
    b_fpr = float(b_fp / b_total) if b_total > 0 else 0.0
    b_fpr_ci = wilson_ci(b_fp, b_total)

    present_labels = sorted(set(int(x) for x in np.unique(np.concatenate([yt, yp]))))
    present_names = [class_names[i] for i in present_labels]
    mp_p, mr_p, mf1_p, _ = precision_recall_fscore_support(
        yt, yp, labels=present_labels, average="macro", zero_division=0
    )

    rep_d = classification_report(
        yt, yp, labels=list(range(len(class_names))), target_names=class_names, output_dict=True, zero_division=0
    )
    weak = {}
    for c in WEAK_CLASSES:
        sup = int(rep_d[c]["support"])
        c_idx = class_names.index(c)
        tp = int(np.sum((yt == c_idx) & (yp == c_idx)))
        r_ci = wilson_ci(tp, sup) if sup > 0 else None
        weak[c] = {
            "precision": round(float(rep_d[c]["precision"]), 4),
            "recall": round(float(rep_d[c]["recall"]), 4),
            "recall_95ci": r_ci,
            "f1": round(float(rep_d[c]["f1-score"]), 4),
            "support": sup,
        }

    return {
        "total_rows": int(len(yt)),
        "present_classes": present_names,
        "accuracy": round(acc, 6),
        "accuracy_95ci": acc_ci,
        "macro_precision_all15": round(float(mp), 6),
        "macro_recall_all15": round(float(mr), 6),
        "macro_f1_all15": round(float(mf1), 6),
        "macro_precision_present": round(float(mp_p), 6),
        "macro_recall_present": round(float(mr_p), 6),
        "macro_f1_present": round(float(mf1_p), 6),
        "weighted_f1": round(float(wf1), 6),
        "benign_total": b_total,
        "benign_fp": b_fp,
        "benign_fpr": round(b_fpr, 6),
        "benign_fpr_95ci": b_fpr_ci,
        "weak_classes": weak,
    }


def main() -> None:
    t0 = time.perf_counter()
    active_bundle = load_trained_bundle()
    feature_cols: list[str] = list(active_bundle["feature_columns"])
    active_le: LabelEncoder = active_bundle["label_encoder"]
    class_names = [str(c) for c in active_le.classes_]
    benign_idx = class_names.index("BENIGN")

    assert len(feature_cols) == 77, f"Expected 77 features, got {len(feature_cols)}"
    assert len(class_names) == 15, f"Expected 15 classes, got {len(class_names)}"

    print("Step 1: Building deduplicated representative dataset (train/val/test)...", flush=True)
    rare_classes = {
        "Web Attack - XSS",
        "Web Attack - Sql Injection",
        "Web Attack - Brute Force",
        "Infiltration",
        "Heartbleed",
        "Bot",
    }
    rare_frames = []
    major_frames = []
    for chunk in pd.read_csv(PREPARED_CSV, chunksize=250000, low_memory=False):
        chunk.columns = [c.strip() for c in chunk.columns]
        lbls = chunk["Label"].astype(str).str.strip()
        is_rare = lbls.isin(rare_classes)
        if is_rare.any():
            rare_frames.append(chunk.loc[is_rare])
        maj = chunk.loc[~is_rare]
        if not maj.empty:
            major_frames.append(maj.sample(frac=0.08, random_state=42))

    df_rep = pd.concat(rare_frames + major_frames, ignore_index=True)
    del rare_frames, major_frames
    gc.collect()

    X_rep_raw = df_rep[feature_cols].replace([np.inf, -np.inf], np.nan).astype(np.float32)
    y_rep = active_le.transform(df_rep["Label"].astype(str).str.strip())
    rep_keep = ~X_rep_raw.duplicated(keep="first").to_numpy()
    X_rep_raw = X_rep_raw.loc[rep_keep].reset_index(drop=True)
    y_rep = y_rep[rep_keep]
    del df_rep
    gc.collect()

    # 80/20 train_full / untouched test, then 80/20 train / val (early stopping ONLY on val)
    X_tr_full, X_test, y_tr_full, y_test = train_test_split(
        X_rep_raw, y_rep, test_size=0.20, stratify=y_rep, random_state=42
    )
    X_tr, X_val, y_tr, y_val = train_test_split(
        X_tr_full, y_tr_full, test_size=0.20, stratify=y_tr_full, random_state=42
    )
    del X_rep_raw, X_tr_full, y_tr_full
    gc.collect()

    # Fit preprocessing strictly on X_tr
    imp_r = SimpleImputer(strategy="median")
    scl_r = StandardScaler()
    X_tr_sc = scl_r.fit_transform(imp_r.fit_transform(X_tr)).astype(np.float32)
    X_val_sc = scl_r.transform(imp_r.transform(X_val)).astype(np.float32)
    X_test_sc = scl_r.transform(imp_r.transform(X_test)).astype(np.float32)

    # Audit duplicate overlap across train / val / test
    tr_hashes = row_hash_set(X_tr_sc)
    val_hashes = row_hash_set(X_val_sc)
    test_hashes = row_hash_set(X_test_sc)
    overlap_audit = {
        "train_rows": int(len(X_tr)),
        "val_rows": int(len(X_val)),
        "test_rows": int(len(X_test)),
        "train_val_scaled_overlap": int(sum(1 for h in val_hashes if h in tr_hashes)),
        "train_test_scaled_overlap": int(sum(1 for h in test_hashes if h in tr_hashes)),
        "val_test_scaled_overlap": int(sum(1 for h in test_hashes if h in val_hashes)),
    }

    # Train rep_minority_model using val for early stopping (never test!)
    print("Step 2: Training rep_minority_model with validation early stopping...", flush=True)
    counts_tr = np.bincount(y_tr, minlength=len(class_names))
    sw_tr = np.minimum(8.0, np.sqrt(np.max(counts_tr) / np.maximum(counts_tr, 1)))[y_tr]
    clf_rep = XGBClassifier(
        n_estimators=300,
        max_depth=5,
        min_child_weight=5,
        learning_rate=0.07,
        subsample=0.8,
        colsample_bytree=0.8,
        gamma=0.2,
        reg_alpha=0.5,
        reg_lambda=2.0,
        objective="multi:softprob",
        eval_metric="mlogloss",
        early_stopping_rounds=20,
        tree_method="hist",
        n_jobs=4,
        random_state=42,
    )
    clf_rep.fit(X_tr_sc, y_tr, sample_weight=sw_tr, eval_set=[(X_val_sc, y_val)], verbose=False)

    # Save experimental bundle (inactive!)
    rep_bundle = {
        "model": clf_rep,
        "imputer": imp_r,
        "scaler": scl_r,
        "label_encoder": active_le,
        "feature_columns": feature_cols,
        "metadata": {
            "model_name": "rep_minority_xgb_experimental",
            "model_version": "exp-minority-1.0",
            "algorithm": "XGBClassifier",
            "experimental_only": True,
            "best_iteration": int(getattr(clf_rep, "best_iteration", clf_rep.n_estimators)),
            "n_features": len(feature_cols),
            "n_classes": len(class_names),
        },
    }
    joblib.dump(rep_bundle, EXP_MODEL_PATH)
    print(f"Saved experimental model to {EXP_MODEL_PATH}", flush=True)

    # Verify schema compatibility
    schema_check = {
        "active_features": len(active_bundle["feature_columns"]),
        "rep_features": len(rep_bundle["feature_columns"]),
        "features_identical_order": list(active_bundle["feature_columns"]) == list(rep_bundle["feature_columns"]),
        "active_classes": [str(c) for c in active_bundle["label_encoder"].classes_],
        "rep_classes": [str(c) for c in rep_bundle["label_encoder"].classes_],
        "classes_identical_mapping": list(active_bundle["label_encoder"].classes_) == list(rep_bundle["label_encoder"].classes_),
    }

    # Evaluate both on untouched holdout test split
    print("Step 3: Evaluating both models on untouched holdout test split...", flush=True)
    X_test_act = active_bundle["scaler"].transform(active_bundle["imputer"].transform(X_test)).astype(np.float32)
    p_act_test = active_bundle["model"].predict(X_test_act)
    p_rep_test = clf_rep.predict(X_test_sc)

    holdout_comparison = {
        "active_model": compute_metrics(y_test, p_act_test, class_names, benign_idx),
        "rep_minority_model": compute_metrics(y_test, p_rep_test, class_names, benign_idx),
    }

    del X_tr, X_val, X_test, X_tr_sc, X_val_sc, X_test_sc, X_test_act
    gc.collect()

    # Evaluate both on ALL 8 independent CICIDS2017 capture-day CSVs
    print("Step 4: Evaluating both models across all 8 capture-day CSVs...", flush=True)
    capture_days = [
        "Monday-WorkingHours.pcap_ISCX.csv",
        "Tuesday-WorkingHours.pcap_ISCX.csv",
        "Wednesday-workingHours.pcap_ISCX.csv",
        "Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv",
        "Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv",
        "Friday-WorkingHours-Morning.pcap_ISCX.csv",
        "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv",
        "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv",
    ]
    capture_day_results: dict[str, Any] = {}
    for fname in capture_days:
        fpath = RAW_CVE_DIR / fname
        if not fpath.is_file():
            continue
        yt_all, pa_all, pr_all = [], [], []
        for chunk in pd.read_csv(fpath, chunksize=150000, low_memory=False):
            chunk.columns = [c.strip() for c in chunk.columns]
            lbl_str = chunk["Label"].astype(str).str.strip()
            # Map any encoding artifact in raw CSV labels if present (e.g. Web Attack \x96 -> -)
            lbl_str = lbl_str.str.replace("\x96", "-", regex=False).str.replace("–", "-", regex=False)
            lbl_str = lbl_str.str.replace(r"\s+", " ", regex=True)
            lbl_str = lbl_str.str.replace("Web Attack - Brute Force", "Web Attack - Brute Force", regex=False)
            # Only keep rows whose label is in active_le.classes_
            valid_mask = lbl_str.isin(class_names)
            if not valid_mask.all():
                # normalize double spaces around hyphen
                lbl_str = lbl_str.str.replace("Web Attack - ", "Web Attack - ", regex=False)
                valid_mask = lbl_str.isin(class_names)
            chunk = chunk.loc[valid_mask]
            if chunk.empty:
                continue
            yt_c = active_le.transform(lbl_str.loc[valid_mask])
            Xc_raw = chunk[feature_cols].replace([np.inf, -np.inf], np.nan).astype(np.float32)

            Xc_act = active_bundle["scaler"].transform(active_bundle["imputer"].transform(Xc_raw)).astype(np.float32)
            Xc_rep = scl_r.transform(imp_r.transform(Xc_raw)).astype(np.float32)

            yt_all.append(yt_c)
            pa_all.append(active_bundle["model"].predict(Xc_act))
            pr_all.append(clf_rep.predict(Xc_rep))

        yt_day = np.concatenate(yt_all)
        pa_day = np.concatenate(pa_all)
        pr_day = np.concatenate(pr_all)
        capture_day_results[fname] = {
            "active_model": compute_metrics(yt_day, pa_day, class_names, benign_idx),
            "rep_minority_model": compute_metrics(yt_day, pr_day, class_names, benign_idx),
        }
        print(
            f"  {fname}: rows={len(yt_day)} | active_acc={capture_day_results[fname]['active_model']['accuracy']} "
            f"rep_acc={capture_day_results[fname]['rep_minority_model']['accuracy']}",
            flush=True,
        )

    out = {
        "elapsed_s": round(time.perf_counter() - t0, 2),
        "experimental_model_path": str(EXP_MODEL_PATH),
        "schema_verification": schema_check,
        "duplicate_overlap_audit": overlap_audit,
        "untouched_holdout_comparison": holdout_comparison,
        "capture_day_results": capture_day_results,
    }
    out_path = OUT_DIR / "minority_validation_results.json"
    out_path.write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(f"Wrote {out_path}", flush=True)


if __name__ == "__main__":
    main()
