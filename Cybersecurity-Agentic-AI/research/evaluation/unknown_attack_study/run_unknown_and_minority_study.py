"""Phase: Duplicate-Aware Evaluation, Unknown-Attack Detection, and Minority-Class Study.

Preserves active_model.joblib and PostgreSQL untouched.
- Task 1: Audits exact/near-duplicate overlaps and builds a feature-deduplicated split.
- Task 2: Evaluates UNCERTAIN gates (confidence/entropy, IsolationForest, PCA reconstruction)
  calibrated strictly on known-day validation data and tested on unseen Tuesday Patator
  & unseen Monday BENIGN.
- Task 3: Evaluates full real minority-class representation (without synthetic oversampling)
  and bounded weighting on Web Attack - XSS, Sql Injection, Brute Force, Infiltration, Heartbleed.
"""

from __future__ import annotations

import gc
import json
from pathlib import Path
import sys
import time
from typing import Any

import numpy as np
import pandas as pd
from sklearn.decomposition import PCA
from sklearn.ensemble import IsolationForest
from sklearn.impute import SimpleImputer
from sklearn.metrics import accuracy_score, classification_report, precision_recall_fscore_support
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder, StandardScaler
from xgboost import XGBClassifier

ROOT_DIR = Path(r"C:\Users\kolik\OneDrive\Documents\Major\Cybersecurity-Agentic-AI")
BACKEND_DIR = ROOT_DIR / "backend"
sys.path.insert(0, str(BACKEND_DIR))

from ml.predict import load_trained_bundle
from ml.preprocessing import load_csv_datasets_stratified

OUT_DIR = ROOT_DIR / "research" / "evaluation" / "unknown_attack_study"
OUT_DIR.mkdir(parents=True, exist_ok=True)
PREPARED_CSV = BACKEND_DIR / "dataset" / "prepared" / "cicids2017_prepared.csv"
RAW_CVE_DIR = BACKEND_DIR / "dataset" / "MachineLearningCVE"


def row_hashes(arr: np.ndarray) -> np.ndarray:
    arr_c = np.ascontiguousarray(arr, dtype=np.float32)
    return pd.util.hash_array(arr_c.view(np.uint8).reshape(arr_c.shape[0], -1).apply(bytes, axis=1) if False else np.array([r.tobytes() for r in arr_c], dtype=object))


def fast_row_hashes(arr: np.ndarray) -> set[bytes]:
    arr_c = np.ascontiguousarray(arr, dtype=np.float32)
    return {r.tobytes() for r in arr_c}


def main():
    t0_all = time.perf_counter()
    active_bundle = load_trained_bundle()
    feature_cols: list[str] = list(active_bundle["feature_columns"])
    active_le: LabelEncoder = active_bundle["label_encoder"]
    class_names = [str(c) for c in active_le.classes_]
    benign_idx = class_names.index("BENIGN")

    # =========================================================================
    # TASK 1: Duplicate-Aware Audit & Feature-Deduplicated Split
    # =========================================================================
    print("Task 1: Loading 200k stratified sample for duplicate-aware audit...", flush=True)
    df_200k, _ = load_csv_datasets_stratified(PREPARED_CSV, target_column="Label", max_rows=200000)
    X_raw_200k = df_200k[feature_cols].replace([np.inf, -np.inf], np.nan).astype(np.float32)
    y_200k = active_le.transform(df_200k["Label"].astype(str).str.strip())

    # Audit exact 77-feature duplicates & conflicting labels across the 200k sample
    df_dedup_check = X_raw_200k.copy()
    df_dedup_check["_label"] = y_200k
    exact_raw_dups = int(X_raw_200k.duplicated(keep="first").sum())
    conflicting_groups = df_dedup_check.groupby(list(feature_cols), dropna=False)["_label"].nunique()
    conflicting_raw_feature_groups = int((conflicting_groups > 1).sum())
    del df_dedup_check

    # Reconstruct exact Phase 5 split to audit the 38 scaled float32 overlaps
    X_tr_p5, X_te_p5, y_tr_p5, y_te_p5 = train_test_split(
        X_raw_200k, y_200k, test_size=0.20, stratify=y_200k, random_state=42
    )
    X_tr_p5_sc = active_bundle["scaler"].transform(active_bundle["imputer"].transform(X_tr_p5)).astype(np.float32)
    X_te_p5_sc = active_bundle["scaler"].transform(active_bundle["imputer"].transform(X_te_p5)).astype(np.float32)
    tr_map: dict[bytes, set[int]] = {}
    for row_b, lbl in zip((r.tobytes() for r in np.ascontiguousarray(X_tr_p5_sc)), y_tr_p5):
        tr_map.setdefault(row_b, set()).add(int(lbl))

    overlap_total = 0
    overlap_same_label = 0
    overlap_conflict_label = 0
    for row_b, lbl in zip((r.tobytes() for r in np.ascontiguousarray(X_te_p5_sc)), y_te_p5):
        if row_b in tr_map:
            overlap_total += 1
            if int(lbl) in tr_map[row_b]:
                overlap_same_label += 1
            else:
                overlap_conflict_label += 1

    # Create a clean feature-deduplicated dataset (drop duplicate feature vectors, keeping first)
    keep_mask = ~X_raw_200k.duplicated(keep="first").to_numpy()
    X_unique = X_raw_200k.loc[keep_mask].reset_index(drop=True)
    y_unique = y_200k[keep_mask]
    X_u_tr_full, X_u_test, y_u_tr_full, y_u_test = train_test_split(
        X_unique, y_unique, test_size=0.20, stratify=y_unique, random_state=42
    )
    X_u_tr, X_u_val, y_u_tr, y_u_val = train_test_split(
        X_u_tr_full, y_u_tr_full, test_size=0.20, stratify=y_u_tr_full, random_state=42
    )

    imp_u = SimpleImputer(strategy="median")
    scl_u = StandardScaler()
    X_u_tr_sc = scl_u.fit_transform(imp_u.fit_transform(X_u_tr)).astype(np.float32)
    X_u_val_sc = scl_u.transform(imp_u.transform(X_u_val)).astype(np.float32)
    X_u_test_sc = scl_u.transform(imp_u.transform(X_u_test)).astype(np.float32)

    # Verify zero overlap in deduplicated split
    u_tr_bytes = fast_row_hashes(X_u_tr_sc)
    u_te_bytes = [r.tobytes() for r in np.ascontiguousarray(X_u_test_sc)]
    u_overlap = sum(1 for b in u_te_bytes if b in u_tr_bytes)

    del df_200k, X_raw_200k, X_tr_p5, X_te_p5, X_tr_p5_sc, X_te_p5_sc, X_unique
    gc.collect()

    # =========================================================================
    # TASK 3: Minority-Class Representative Data Study (No Synthetic Oversampling)
    # =========================================================================
    print("Task 3: Loading full real minority rows + representative BENIGN/major sample...", flush=True)
    # Load prepared CSV in chunks: take ALL real rows of rare classes (<= 2000 rows in dataset)
    # and stratified sample of larger classes up to 250k total, deduplicated on 77 features.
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

    X_r_tr_full, X_r_test, y_r_tr_full, y_r_test = train_test_split(
        X_rep_raw, y_rep, test_size=0.20, stratify=y_rep, random_state=42
    )
    imp_r = SimpleImputer(strategy="median")
    scl_r = StandardScaler()
    X_r_tr_sc = scl_r.fit_transform(imp_r.fit_transform(X_r_tr_full)).astype(np.float32)
    X_r_test_sc = scl_r.transform(imp_r.transform(X_r_test)).astype(np.float32)

    # Train regularized XGBoost with bounded sqrt weights on representative minority split
    counts_r = np.bincount(y_r_tr_full)
    sw_r = np.minimum(8.0, np.sqrt(np.max(counts_r) / np.maximum(counts_r, 1)))[y_r_tr_full]
    clf_rep = XGBClassifier(
        n_estimators=200,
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
        tree_method="hist",
        n_jobs=4,
        random_state=42,
    )
    clf_rep.fit(X_r_tr_sc, y_r_tr_full, sample_weight=sw_r, verbose=False)

    # Evaluate both active_model.joblib and clf_rep on the SAME untouched X_u_test (deduped 200k holdout)
    # AND on X_r_test (representative minority holdout)
    X_u_test_act = active_bundle["scaler"].transform(active_bundle["imputer"].transform(X_u_test)).astype(np.float32)
    p_act_on_u = active_bundle["model"].predict(X_u_test_act)
    p_rep_on_u = clf_rep.predict(scl_r.transform(imp_r.transform(X_u_test)).astype(np.float32))

    p_act_on_r = active_bundle["model"].predict(
        active_bundle["scaler"].transform(active_bundle["imputer"].transform(X_r_test)).astype(np.float32)
    )
    p_rep_on_r = clf_rep.predict(X_r_test_sc)

    def summarize_eval(yt, yp):
        acc = float(accuracy_score(yt, yp))
        mp, mr, mf1, _ = precision_recall_fscore_support(yt, yp, average="macro", zero_division=0)
        _, _, wf1, _ = precision_recall_fscore_support(yt, yp, average="weighted", zero_division=0)
        b_mask = yt == benign_idx
        b_fpr = float(np.sum((yp != benign_idx) & b_mask) / np.sum(b_mask))
        rep_d = classification_report(
            yt, yp, labels=list(range(len(class_names))), target_names=class_names, output_dict=True, zero_division=0
        )
        weak = {
            c: {
                "precision": round(float(rep_d[c]["precision"]), 4),
                "recall": round(float(rep_d[c]["recall"]), 4),
                "f1": round(float(rep_d[c]["f1-score"]), 4),
                "support": int(rep_d[c]["support"]),
            }
            for c in [
                "Web Attack - XSS",
                "Web Attack - Sql Injection",
                "Web Attack - Brute Force",
                "Infiltration",
                "Heartbleed",
            ]
        }
        return {
            "accuracy": round(acc, 6),
            "macro_f1": round(float(mf1), 6),
            "weighted_f1": round(float(wf1), 6),
            "benign_fpr": round(b_fpr, 6),
            "weak_classes": weak,
        }

    minority_comparison = {
        "on_dedup_200k_test": {
            "active_model": summarize_eval(y_u_test, p_act_on_u),
            "rep_minority_model": summarize_eval(y_u_test, p_rep_on_u),
        },
        "on_representative_minority_test": {
            "active_model": summarize_eval(y_r_test, p_act_on_r),
            "rep_minority_model": summarize_eval(y_r_test, p_rep_on_r),
        },
    }

    del X_rep_raw, X_r_tr_full, X_r_test, X_r_tr_sc, X_r_test_sc
    gc.collect()

    # =========================================================================
    # TASK 2: Unknown Attack Detection (Monday=Unseen BENIGN, Tuesday=Unseen Attack)
    # =========================================================================
    print("Task 2: Training known-day (Wed+Thu+Fri) models & calibrating UNCERTAIN gates...", flush=True)
    known_files = [
        RAW_CVE_DIR / "Wednesday-workingHours.pcap_ISCX.csv",
        RAW_CVE_DIR / "Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv",
        RAW_CVE_DIR / "Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv",
        RAW_CVE_DIR / "Friday-WorkingHours-Morning.pcap_ISCX.csv",
        RAW_CVE_DIR / "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv",
        RAW_CVE_DIR / "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv",
    ]
    df_known, _ = load_csv_datasets_stratified(known_files, target_column="Label", max_rows=120000)
    le_k = LabelEncoder()
    y_k = le_k.fit_transform(df_known["Label"].astype(str).str.strip())
    X_k_raw = df_known[feature_cols].replace([np.inf, -np.inf], np.nan).astype(np.float32)
    del df_known
    gc.collect()

    X_k_tr, X_k_val, y_k_tr, y_k_val = train_test_split(
        X_k_raw, y_k, test_size=0.25, stratify=y_k, random_state=42
    )
    imp_k = SimpleImputer(strategy="median")
    scl_k = StandardScaler()
    X_k_tr_sc = scl_k.fit_transform(imp_k.fit_transform(X_k_tr)).astype(np.float32)
    X_k_val_sc = scl_k.transform(imp_k.transform(X_k_val)).astype(np.float32)
    benign_k_idx = int(le_k.transform(["BENIGN"])[0])

    xgb_k = XGBClassifier(
        n_estimators=150,
        max_depth=5,
        min_child_weight=5,
        learning_rate=0.07,
        subsample=0.8,
        colsample_bytree=0.8,
        objective="multi:softprob",
        eval_metric="mlogloss",
        tree_method="hist",
        n_jobs=4,
        random_state=42,
    )
    xgb_k.fit(X_k_tr_sc, y_k_tr, verbose=False)

    # Fit IsolationForest & PCA reconstruction on known BENIGN training rows only
    X_k_tr_benign = X_k_tr_sc[y_k_tr == benign_k_idx]
    iso_k = IsolationForest(n_estimators=150, contamination=0.01, random_state=42, n_jobs=4)
    iso_k.fit(X_k_tr_benign)

    pca_k = PCA(n_components=20, random_state=42)
    pca_k.fit(X_k_tr_benign)

    # Calibrate rejection thresholds strictly on X_k_val (known-day BENIGN validation)
    val_probs = xgb_k.predict_proba(X_k_val_sc)
    val_pred = np.argmax(val_probs, axis=1)
    val_b_mask = y_k_val == benign_k_idx
    val_b_sc = X_k_val_sc[val_b_mask]

    val_b_conf = val_probs[val_b_mask, benign_k_idx]
    val_b_iso = -iso_k.decision_function(val_b_sc)  # higher = more anomalous
    val_b_pca_err = np.mean((val_b_sc - pca_k.inverse_transform(pca_k.transform(val_b_sc))) ** 2, axis=1)

    # Calibrate thresholds at target 1% and 2% validation BENIGN FPR
    conf_thresh_1pct = float(np.quantile(val_b_conf, 0.01))
    conf_thresh_2pct = float(np.quantile(val_b_conf, 0.02))
    iso_thresh_1pct = float(np.quantile(val_b_iso, 0.99))
    iso_thresh_2pct = float(np.quantile(val_b_iso, 0.98))
    pca_thresh_1pct = float(np.quantile(val_b_pca_err, 0.99))
    pca_thresh_2pct = float(np.quantile(val_b_pca_err, 0.98))

    # Evaluate on unseen Monday (BENIGN only) and unseen Tuesday (BENIGN + unseen Patator attacks)
    def eval_unseen_csv(csv_path: Path) -> dict[str, Any]:
        counts = {
            "benign_total": 0,
            "attack_total": 0,
            "xgb_only_benign_fp": 0,
            "xgb_only_attack_tp": 0,
            "conf_1pct_benign_flag": 0,
            "conf_1pct_attack_flag": 0,
            "conf_2pct_benign_flag": 0,
            "conf_2pct_attack_flag": 0,
            "iso_1pct_benign_flag": 0,
            "iso_1pct_attack_flag": 0,
            "iso_2pct_benign_flag": 0,
            "iso_2pct_attack_flag": 0,
            "pca_1pct_benign_flag": 0,
            "pca_1pct_attack_flag": 0,
            "pca_2pct_benign_flag": 0,
            "pca_2pct_attack_flag": 0,
        }
        for chunk in pd.read_csv(csv_path, chunksize=100000, low_memory=False):
            chunk.columns = [c.strip() for c in chunk.columns]
            lbls = chunk["Label"].astype(str).str.strip().to_numpy()
            Xc = scl_k.transform(
                imp_k.transform(chunk[feature_cols].replace([np.inf, -np.inf], np.nan).astype(np.float32))
            ).astype(np.float32)
            probs = xgb_k.predict_proba(Xc)
            preds = np.argmax(probs, axis=1)
            b_conf = probs[:, benign_k_idx]
            iso_scores = -iso_k.decision_function(Xc)
            pca_errs = np.mean((Xc - pca_k.inverse_transform(pca_k.transform(Xc))) ** 2, axis=1)

            is_b = lbls == "BENIGN"
            is_a = ~is_b
            counts["benign_total"] += int(np.sum(is_b))
            counts["attack_total"] += int(np.sum(is_a))

            xgb_mal = preds != benign_k_idx
            counts["xgb_only_benign_fp"] += int(np.sum(is_b & xgb_mal))
            counts["xgb_only_attack_tp"] += int(np.sum(is_a & xgb_mal))

            counts["conf_1pct_benign_flag"] += int(np.sum(is_b & (xgb_mal | (b_conf < conf_thresh_1pct))))
            counts["conf_1pct_attack_flag"] += int(np.sum(is_a & (xgb_mal | (b_conf < conf_thresh_1pct))))
            counts["conf_2pct_benign_flag"] += int(np.sum(is_b & (xgb_mal | (b_conf < conf_thresh_2pct))))
            counts["conf_2pct_attack_flag"] += int(np.sum(is_a & (xgb_mal | (b_conf < conf_thresh_2pct))))

            counts["iso_1pct_benign_flag"] += int(np.sum(is_b & (xgb_mal | (iso_scores > iso_thresh_1pct))))
            counts["iso_1pct_attack_flag"] += int(np.sum(is_a & (xgb_mal | (iso_scores > iso_thresh_1pct))))
            counts["iso_2pct_benign_flag"] += int(np.sum(is_b & (xgb_mal | (iso_scores > iso_thresh_2pct))))
            counts["iso_2pct_attack_flag"] += int(np.sum(is_a & (xgb_mal | (iso_scores > iso_thresh_2pct))))

            counts["pca_1pct_benign_flag"] += int(np.sum(is_b & (xgb_mal | (pca_errs > pca_thresh_1pct))))
            counts["pca_1pct_attack_flag"] += int(np.sum(is_a & (xgb_mal | (pca_errs > pca_thresh_1pct))))
            counts["pca_2pct_benign_flag"] += int(np.sum(is_b & (xgb_mal | (pca_errs > pca_thresh_2pct))))
            counts["pca_2pct_attack_flag"] += int(np.sum(is_a & (xgb_mal | (pca_errs > pca_thresh_2pct))))

        bt = max(1, counts["benign_total"])
        at = counts["attack_total"]
        summary = {"benign_total": counts["benign_total"], "attack_total": at}
        for k in ["xgb_only", "conf_1pct", "conf_2pct", "iso_1pct", "iso_2pct", "pca_1pct", "pca_2pct"]:
            bf = counts[f"{k}_benign_fp"] if k == "xgb_only" else counts[f"{k}_benign_flag"]
            af = counts[f"{k}_attack_tp"] if k == "xgb_only" else counts[f"{k}_attack_flag"]
            summary[k] = {
                "benign_fpr": round(bf / bt, 6),
                "unknown_attack_recall": round(af / at, 6) if at > 0 else None,
                "flagged_attacks": af,
                "flagged_benign": bf,
            }
        return summary

    print("Task 2: Evaluating on unseen Monday & unseen Tuesday...", flush=True)
    monday_unseen = eval_unseen_csv(RAW_CVE_DIR / "Monday-WorkingHours.pcap_ISCX.csv")
    tuesday_unseen = eval_unseen_csv(RAW_CVE_DIR / "Tuesday-WorkingHours.pcap_ISCX.csv")

    report = {
        "elapsed_s": round(time.perf_counter() - t0_all, 2),
        "task1_duplicate_audit": {
            "sample_rows": 200000,
            "exact_raw_77feat_duplicates": exact_raw_dups,
            "conflicting_raw_feature_groups": conflicting_raw_feature_groups,
            "phase5_scaled_float32_overlaps": overlap_total,
            "phase5_same_label_overlaps": overlap_same_label,
            "phase5_conflicting_label_overlaps": overlap_conflict_label,
            "dedup_split_train_rows": len(X_u_tr),
            "dedup_split_val_rows": len(X_u_val),
            "dedup_split_test_rows": len(X_u_test),
            "dedup_split_test_train_overlap": u_overlap,
        },
        "task2_unknown_attack_detection": {
            "calibrated_thresholds": {
                "conf_thresh_1pct": round(conf_thresh_1pct, 6),
                "conf_thresh_2pct": round(conf_thresh_2pct, 6),
                "iso_thresh_1pct": round(iso_thresh_1pct, 6),
                "iso_thresh_2pct": round(iso_thresh_2pct, 6),
                "pca_thresh_1pct": round(pca_thresh_1pct, 6),
                "pca_thresh_2pct": round(pca_thresh_2pct, 6),
            },
            "unseen_monday": monday_unseen,
            "unseen_tuesday_patator": tuesday_unseen,
        },
        "task3_minority_class_comparison": minority_comparison,
    }
    out_path = OUT_DIR / "unknown_and_minority_results.json"
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"Wrote {out_path}", flush=True)


if __name__ == "__main__":
    main()
