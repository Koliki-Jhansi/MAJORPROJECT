"""Controlled XGBoost Overfitting-Reduction Experiment.

Preserves active_model.joblib, experimental models, and PostgreSQL 19 untouched.
- Duplicate-aware 64/16/20 train/val/test split on 200k stratified CICIDS2017 sample.
- Preprocessing (SimpleImputer + StandardScaler) fitted strictly on train.
- Early stopping on val only (never test).
- No blind class weighting or oversampling.
- Compares active_model.joblib + 4 controlled XGBoost configurations on:
  1. Train / Val / Untouched Test (Acc, Macro P/R/F1, Weighted F1, BENIGN FPR & FP,
     per-class P/R/F1, confusion matrix, train-val gap).
  2. All 8 CICIDS2017 capture-day CSVs (~2.83M flows, including latin1 WebAttacks).
  3. Strict Leave-Monday-Out & Leave-Tuesday-Out unseen-day generalization
     (diagnosing overfitting vs. dataset shift vs. class imbalance).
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
from sklearn.impute import SimpleImputer
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    precision_recall_fscore_support,
)
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder, StandardScaler
from xgboost import XGBClassifier

ROOT_DIR = Path(r"C:\Users\kolik\OneDrive\Documents\Major\Cybersecurity-Agentic-AI")
BACKEND_DIR = ROOT_DIR / "backend"
sys.path.insert(0, str(BACKEND_DIR))

from ml.predict import load_trained_bundle
from ml.preprocessing import load_csv_datasets_stratified

OUT_DIR = ROOT_DIR / "research" / "evaluation" / "overfitting_study"
OUT_DIR.mkdir(parents=True, exist_ok=True)
PREPARED_CSV = BACKEND_DIR / "dataset" / "prepared" / "cicids2017_prepared.csv"
RAW_CVE_DIR = BACKEND_DIR / "dataset" / "MachineLearningCVE"

CANDIDATES: dict[str, dict[str, Any]] = {
    "baseline_unreg": {
        "n_estimators": 250,
        "max_depth": 8,
        "learning_rate": 0.10,
        "min_child_weight": 1,
        "subsample": 1.0,
        "colsample_bytree": 1.0,
        "gamma": 0.0,
        "reg_alpha": 0.0,
        "reg_lambda": 1.0,
    },
    "cand_1_mild_reg": {
        "n_estimators": 300,
        "max_depth": 6,
        "learning_rate": 0.08,
        "min_child_weight": 3,
        "subsample": 0.85,
        "colsample_bytree": 0.85,
        "gamma": 0.1,
        "reg_alpha": 0.1,
        "reg_lambda": 2.0,
    },
    "cand_2_mod_reg": {
        "n_estimators": 300,
        "max_depth": 5,
        "learning_rate": 0.07,
        "min_child_weight": 5,
        "subsample": 0.80,
        "colsample_bytree": 0.80,
        "gamma": 0.2,
        "reg_alpha": 0.5,
        "reg_lambda": 3.0,
    },
    "cand_3_strong_reg": {
        "n_estimators": 350,
        "max_depth": 4,
        "learning_rate": 0.05,
        "min_child_weight": 10,
        "subsample": 0.75,
        "colsample_bytree": 0.75,
        "gamma": 0.5,
        "reg_alpha": 1.0,
        "reg_lambda": 5.0,
    },
}


def eval_metrics(
    yt: np.ndarray,
    yp: np.ndarray,
    class_names: list[str],
    benign_idx: int,
    include_cm: bool = False,
) -> dict[str, Any]:
    acc = float(accuracy_score(yt, yp))
    mp, mr, mf1, _ = precision_recall_fscore_support(yt, yp, average="macro", zero_division=0)
    _, _, wf1, _ = precision_recall_fscore_support(yt, yp, average="weighted", zero_division=0)
    b_mask = yt == benign_idx
    b_tot = int(np.sum(b_mask))
    b_fp = int(np.sum((yp != benign_idx) & b_mask))
    b_fpr = float(b_fp / b_tot) if b_tot > 0 else 0.0

    rep = classification_report(
        yt, yp, labels=list(range(len(class_names))), target_names=class_names, output_dict=True, zero_division=0
    )
    per_class = {
        c: {
            "precision": round(float(rep[c]["precision"]), 4),
            "recall": round(float(rep[c]["recall"]), 4),
            "f1": round(float(rep[c]["f1-score"]), 4),
            "support": int(rep[c]["support"]),
        }
        for c in class_names
    }
    out: dict[str, Any] = {
        "rows": int(len(yt)),
        "accuracy": round(acc, 6),
        "macro_precision": round(float(mp), 6),
        "macro_recall": round(float(mr), 6),
        "macro_f1": round(float(mf1), 6),
        "weighted_f1": round(float(wf1), 6),
        "benign_total": b_tot,
        "benign_fp": b_fp,
        "benign_fpr": round(b_fpr, 6),
        "per_class": per_class,
    }
    if include_cm:
        out["confusion_matrix"] = confusion_matrix(yt, yp, labels=list(range(len(class_names)))).tolist()
    return out


def normalize_raw_labels(lbl_series: pd.Series) -> pd.Series:
    return (
        lbl_series.astype(str)
        .str.strip()
        .replace(
            {
                "Web Attack ï¿½ Brute Force": "Web Attack - Brute Force",
                "Web Attack ï¿½ XSS": "Web Attack - XSS",
                "Web Attack ï¿½ Sql Injection": "Web Attack - Sql Injection",
            }
        )
    )


def main() -> None:
    t0 = time.perf_counter()
    active_bundle = load_trained_bundle()
    feature_cols: list[str] = list(active_bundle["feature_columns"])
    active_le: LabelEncoder = active_bundle["label_encoder"]
    class_names = [str(c) for c in active_le.classes_]
    benign_idx = class_names.index("BENIGN")
    assert len(feature_cols) == 77 and len(class_names) == 15

    # -------------------------------------------------------------------------
    # 1. Duplicate-aware 64/16/20 train/val/test split (leakage-free)
    # -------------------------------------------------------------------------
    print("Step 1: Loading 200k stratified sample & deduplicating on 77 features...", flush=True)
    df_200k, _ = load_csv_datasets_stratified(PREPARED_CSV, target_column="Label", max_rows=200000)
    X_raw = df_200k[feature_cols].replace([np.inf, -np.inf], np.nan).astype(np.float32)
    y_all = active_le.transform(df_200k["Label"].astype(str).str.strip())

    df_chk = X_raw.copy()
    df_chk["_y"] = y_all
    exact_dups = int(X_raw.duplicated(keep="first").sum())
    conflicting_groups = int((df_chk.groupby(list(feature_cols), dropna=False)["_y"].nunique() > 1).sum())
    del df_chk

    keep_mask = ~X_raw.duplicated(keep="first").to_numpy()
    X_unique = X_raw.loc[keep_mask].reset_index(drop=True)
    y_unique = y_all[keep_mask]
    del df_200k, X_raw, y_all
    gc.collect()

    X_tr_full, X_test, y_tr_full, y_test = train_test_split(
        X_unique, y_unique, test_size=0.20, stratify=y_unique, random_state=42
    )
    X_tr, X_val, y_tr, y_val = train_test_split(
        X_tr_full, y_tr_full, test_size=0.20, stratify=y_tr_full, random_state=42
    )
    del X_unique, X_tr_full, y_tr_full
    gc.collect()

    imp = SimpleImputer(strategy="median")
    scl = StandardScaler()
    X_tr_sc = scl.fit_transform(imp.fit_transform(X_tr)).astype(np.float32)
    X_val_sc = scl.transform(imp.transform(X_val)).astype(np.float32)
    X_test_sc = scl.transform(imp.transform(X_test)).astype(np.float32)

    tr_h = {r.tobytes() for r in np.ascontiguousarray(X_tr_sc)}
    val_h = {r.tobytes() for r in np.ascontiguousarray(X_val_sc)}
    te_h = {r.tobytes() for r in np.ascontiguousarray(X_test_sc)}
    split_audit = {
        "exact_raw_duplicates_removed": exact_dups,
        "conflicting_raw_feature_groups": conflicting_groups,
        "train_rows": int(len(X_tr)),
        "val_rows": int(len(X_val)),
        "test_rows": int(len(X_test)),
        "train_val_overlap": int(sum(1 for h in val_h if h in tr_h)),
        "train_test_overlap": int(sum(1 for h in te_h if h in tr_h)),
        "val_test_overlap": int(sum(1 for h in te_h if h in val_h)),
    }

    # -------------------------------------------------------------------------
    # 2. Train & evaluate controlled candidates + active_model on identical val/test
    # -------------------------------------------------------------------------
    print("Step 2: Training controlled XGBoost candidates with val early stopping...", flush=True)
    X_test_act = active_bundle["scaler"].transform(active_bundle["imputer"].transform(X_test)).astype(np.float32)
    p_act_test = active_bundle["model"].predict(X_test_act)
    p_act_val = active_bundle["model"].predict(
        active_bundle["scaler"].transform(active_bundle["imputer"].transform(X_val)).astype(np.float32)
    )
    p_act_tr = active_bundle["model"].predict(
        active_bundle["scaler"].transform(active_bundle["imputer"].transform(X_tr)).astype(np.float32)
    )

    models_trained: dict[str, XGBClassifier] = {}
    candidate_results: dict[str, Any] = {
        "active_model": {
            "params": {
                k: active_bundle["model"].get_params().get(k)
                for k in [
                    "n_estimators", "max_depth", "learning_rate", "min_child_weight",
                    "subsample", "colsample_bytree", "gamma", "reg_alpha", "reg_lambda",
                ]
            },
            "train_accuracy": round(float(accuracy_score(y_tr, p_act_tr)), 6),
            "val_accuracy": round(float(accuracy_score(y_val, p_act_val)), 6),
            "train_val_gap": round(float(accuracy_score(y_tr, p_act_tr) - accuracy_score(y_val, p_act_val)), 6),
            "train_test_gap": round(float(accuracy_score(y_tr, p_act_tr) - accuracy_score(y_test, p_act_test)), 6),
            "val_metrics": eval_metrics(y_val, p_act_val, class_names, benign_idx),
            "test_metrics": eval_metrics(y_test, p_act_test, class_names, benign_idx, include_cm=True),
        }
    }

    for name, params in CANDIDATES.items():
        t_c = time.perf_counter()
        clf = XGBClassifier(
            **params,
            objective="multi:softprob",
            eval_metric="mlogloss",
            early_stopping_rounds=20,
            tree_method="hist",
            n_jobs=4,
            random_state=42,
        )
        clf.fit(X_tr_sc, y_tr, eval_set=[(X_val_sc, y_val)], verbose=False)
        models_trained[name] = clf

        p_tr = clf.predict(X_tr_sc)
        p_val = clf.predict(X_val_sc)
        p_te = clf.predict(X_test_sc)
        tr_acc = float(accuracy_score(y_tr, p_tr))
        val_acc = float(accuracy_score(y_val, p_val))
        te_acc = float(accuracy_score(y_test, p_te))
        candidate_results[name] = {
            "params": params,
            "best_iteration": int(getattr(clf, "best_iteration", params["n_estimators"])),
            "fit_seconds": round(time.perf_counter() - t_c, 2),
            "train_accuracy": round(tr_acc, 6),
            "val_accuracy": round(val_acc, 6),
            "train_val_gap": round(tr_acc - val_acc, 6),
            "train_test_gap": round(tr_acc - te_acc, 6),
            "val_metrics": eval_metrics(y_val, p_val, class_names, benign_idx),
            "test_metrics": eval_metrics(y_test, p_te, class_names, benign_idx, include_cm=True),
        }
        print(
            f"  {name}: best_iter={candidate_results[name]['best_iteration']} "
            f"gap={candidate_results[name]['train_val_gap']} "
            f"test_acc={te_acc:.6f} test_mf1={candidate_results[name]['test_metrics']['macro_f1']} "
            f"test_fpr={candidate_results[name]['test_metrics']['benign_fpr']}",
            flush=True,
        )

    del X_tr, X_val, X_test, X_tr_sc, X_val_sc, X_test_sc, X_test_act
    gc.collect()

    # -------------------------------------------------------------------------
    # 3. Capture-day evaluation across all 8 MachineLearningCVE CSVs
    # -------------------------------------------------------------------------
    print("Step 3: Evaluating active_model & candidates across all 8 capture-day CSVs...", flush=True)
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
        yt_all: list[np.ndarray] = []
        preds_all: dict[str, list[np.ndarray]] = {"active_model": [], **{k: [] for k in CANDIDATES}}
        for chunk in pd.read_csv(fpath, chunksize=150000, low_memory=False, encoding="latin1"):
            chunk.columns = [c.strip() for c in chunk.columns]
            lbl = normalize_raw_labels(chunk["Label"])
            valid = lbl.isin(class_names)
            chunk = chunk.loc[valid]
            if chunk.empty:
                continue
            yt_all.append(active_le.transform(lbl.loc[valid]))
            Xraw = chunk[feature_cols].replace([np.inf, -np.inf], np.nan).astype(np.float32)
            Xact = active_bundle["scaler"].transform(active_bundle["imputer"].transform(Xraw)).astype(np.float32)
            Xcand = scl.transform(imp.transform(Xraw)).astype(np.float32)
            preds_all["active_model"].append(active_bundle["model"].predict(Xact))
            for name, clf in models_trained.items():
                preds_all[name].append(clf.predict(Xcand))

        yt_day = np.concatenate(yt_all)
        capture_day_results[fname] = {
            mname: eval_metrics(yt_day, np.concatenate(plist), class_names, benign_idx)
            for mname, plist in preds_all.items()
        }
        print(f"  {fname}: rows={len(yt_day)}", flush=True)

    # -------------------------------------------------------------------------
    # 4. Strict Unseen-Day Diagnostic (Wed+Thu+Fri train -> unseen Mon & Tue)
    # -------------------------------------------------------------------------
    print("Step 4: Running strict unseen-day diagnostic (overfitting vs dataset shift)...", flush=True)
    known_files = [RAW_CVE_DIR / f for f in capture_days[2:]]
    df_k, _ = load_csv_datasets_stratified(known_files, target_column="Label", max_rows=120000)
    le_k = LabelEncoder()
    y_k = le_k.fit_transform(normalize_raw_labels(df_k["Label"]))
    Xk_raw = df_k[feature_cols].replace([np.inf, -np.inf], np.nan).astype(np.float32)
    del df_k
    gc.collect()

    Xk_tr, Xk_val, yk_tr, yk_val = train_test_split(Xk_raw, y_k, test_size=0.20, stratify=y_k, random_state=42)
    imp_k = SimpleImputer(strategy="median")
    scl_k = StandardScaler()
    Xk_tr_sc = scl_k.fit_transform(imp_k.fit_transform(Xk_tr)).astype(np.float32)
    Xk_val_sc = scl_k.transform(imp_k.transform(Xk_val)).astype(np.float32)
    benign_k_idx = int(le_k.transform(["BENIGN"])[0])

    unseen_diag: dict[str, Any] = {}
    for dname in ["baseline_unreg", "cand_2_mod_reg"]:
        clf_d = XGBClassifier(
            **CANDIDATES[dname],
            objective="multi:softprob",
            eval_metric="mlogloss",
            early_stopping_rounds=20,
            tree_method="hist",
            n_jobs=4,
            random_state=42,
        )
        clf_d.fit(Xk_tr_sc, yk_tr, eval_set=[(Xk_val_sc, yk_val)], verbose=False)
        tr_a = float(accuracy_score(yk_tr, clf_d.predict(Xk_tr_sc)))
        va_a = float(accuracy_score(yk_val, clf_d.predict(Xk_val_sc)))

        # Unseen Monday & Tuesday
        day_stats = {}
        for day_file in ["Monday-WorkingHours.pcap_ISCX.csv", "Tuesday-WorkingHours.pcap_ISCX.csv"]:
            bt, bf, at, tp = 0, 0, 0, 0
            for chunk in pd.read_csv(RAW_CVE_DIR / day_file, chunksize=150000, low_memory=False, encoding="latin1"):
                chunk.columns = [c.strip() for c in chunk.columns]
                lbl = normalize_raw_labels(chunk["Label"]).to_numpy()
                Xc = scl_k.transform(
                    imp_k.transform(chunk[feature_cols].replace([np.inf, -np.inf], np.nan).astype(np.float32))
                ).astype(np.float32)
                preds = clf_d.predict(Xc)
                is_b = lbl == "BENIGN"
                is_a = ~is_b
                mal = preds != benign_k_idx
                bt += int(np.sum(is_b))
                bf += int(np.sum(is_b & mal))
                at += int(np.sum(is_a))
                tp += int(np.sum(is_a & mal))
            day_stats[day_file] = {
                "benign_total": bt,
                "benign_fp": bf,
                "benign_fpr": round(bf / max(1, bt), 6),
                "attack_total": at,
                "attack_binary_tp": tp,
                "attack_binary_recall": round(tp / at, 6) if at > 0 else None,
            }
        unseen_diag[dname] = {
            "known_train_acc": round(tr_a, 6),
            "known_val_acc": round(va_a, 6),
            "known_train_val_gap": round(tr_a - va_a, 6),
            "unseen_days": day_stats,
        }

    out = {
        "elapsed_s": round(time.perf_counter() - t0, 2),
        "split_audit": split_audit,
        "candidates": candidate_results,
        "capture_day_results": capture_day_results,
        "strict_unseen_day_diagnostic": unseen_diag,
    }
    out_path = OUT_DIR / "overfitting_experiment_results.json"
    out_path.write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(f"Wrote {out_path}", flush=True)


if __name__ == "__main__":
    main()
