"""Independent XGBoost regularization & capture-day generalization study.

Preserves active_model.joblib untouched. Tunes solely on a validation split (never the
final test set), compares active_model.joblib vs. regularized candidates on identical
held-out splits, and evaluates capture-day LODO generalization (Monday, Tuesday, Thursday).
"""

from __future__ import annotations

import gc
import json
from pathlib import Path
import sys
import time
from typing import Any

import joblib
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

OUT_DIR = ROOT_DIR / "research" / "evaluation" / "xgb_generalization"
OUT_DIR.mkdir(parents=True, exist_ok=True)
CANDIDATE_PATH = BACKEND_DIR / "trained_models" / "experiments" / "candidate_xgb_regularized.joblib"
CANDIDATE_PATH.parent.mkdir(parents=True, exist_ok=True)

PREPARED_CSV = BACKEND_DIR / "dataset" / "prepared" / "cicids2017_prepared.csv"
RAW_CVE_DIR = BACKEND_DIR / "dataset" / "MachineLearningCVE"

DAY_FILES = {
    "Monday": ["Monday-WorkingHours.pcap_ISCX.csv"],
    "Tuesday": ["Tuesday-WorkingHours.pcap_ISCX.csv"],
    "Wednesday": ["Wednesday-workingHours.pcap_ISCX.csv"],
    "Thursday": [
        "Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv",
        "Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv",
    ],
    "Friday": [
        "Friday-WorkingHours-Morning.pcap_ISCX.csv",
        "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv",
        "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv",
    ],
}


def compute_metrics(y_true: np.ndarray, y_pred: np.ndarray, class_names: list[str]) -> dict[str, Any]:
    acc = float(accuracy_score(y_true, y_pred))
    mp, mr, mf1, _ = precision_recall_fscore_support(y_true, y_pred, average="macro", zero_division=0)
    _, _, wf1, _ = precision_recall_fscore_support(y_true, y_pred, average="weighted", zero_division=0)

    benign_idx = class_names.index("BENIGN")
    benign_mask = y_true == benign_idx
    benign_fp = int(np.sum((y_pred != benign_idx) & benign_mask))
    benign_total = int(np.sum(benign_mask))
    benign_fpr = float(benign_fp / benign_total) if benign_total > 0 else 0.0

    rep = classification_report(
        y_true,
        y_pred,
        labels=list(range(len(class_names))),
        target_names=class_names,
        output_dict=True,
        zero_division=0,
    )
    per_class = {
        cls: {
            "precision": round(float(rep[cls]["precision"]), 6),
            "recall": round(float(rep[cls]["recall"]), 6),
            "f1": round(float(rep[cls]["f1-score"]), 6),
            "support": int(rep[cls]["support"]),
        }
        for cls in class_names
    }
    cm = confusion_matrix(y_true, y_pred, labels=list(range(len(class_names)))).tolist()
    return {
        "accuracy": round(acc, 6),
        "macro_precision": round(float(mp), 6),
        "macro_recall": round(float(mr), 6),
        "macro_f1": round(float(mf1), 6),
        "weighted_f1": round(float(wf1), 6),
        "benign_fpr": round(benign_fpr, 6),
        "benign_fp": benign_fp,
        "benign_total": benign_total,
        "per_class": per_class,
        "confusion_matrix": cm,
    }


def make_capped_weights(y: np.ndarray, cap: float = 10.0) -> np.ndarray:
    counts = np.bincount(y)
    max_c = float(np.max(counts))
    weights_per_cls = np.minimum(cap, np.sqrt(max_c / np.maximum(counts, 1)))
    return weights_per_cls[y]


def main():
    t_all = time.perf_counter()
    active_bundle = load_trained_bundle()
    feature_cols: list[str] = list(active_bundle["feature_columns"])
    active_le: LabelEncoder = active_bundle["label_encoder"]
    class_names = [str(c) for c in active_le.classes_]

    # 1. Load exact 200k stratified sample and split 160k train_full / 40k final test (random_state=42)
    df, _ = load_csv_datasets_stratified(PREPARED_CSV, target_column="Label", max_rows=200000)
    X_raw = df[feature_cols].replace([np.inf, -np.inf], np.nan).astype(np.float32)
    y_all = active_le.transform(df["Label"].astype(str).str.strip())
    del df
    gc.collect()

    X_train_full_raw, X_test_raw, y_train_full, y_test = train_test_split(
        X_raw, y_all, test_size=0.20, stratify=y_all, random_state=42
    )
    # Split train_full into 128k train + 32k validation (never touch X_test for tuning!)
    X_tr_raw, X_val_raw, y_tr, y_val = train_test_split(
        X_train_full_raw, y_train_full, test_size=0.20, stratify=y_train_full, random_state=42
    )

    # Fit preprocessing strictly on X_tr_raw for validation tuning
    imp_tune = SimpleImputer(strategy="median")
    scl_tune = StandardScaler()
    X_tr = scl_tune.fit_transform(imp_tune.fit_transform(X_tr_raw)).astype(np.float32)
    X_val = scl_tune.transform(imp_tune.transform(X_val_raw)).astype(np.float32)

    candidates = {
        "cand_A_mod_reg": {
            "params": dict(
                n_estimators=200,
                max_depth=5,
                min_child_weight=5,
                learning_rate=0.07,
                subsample=0.8,
                colsample_bytree=0.8,
                gamma=0.2,
                reg_alpha=0.5,
                reg_lambda=2.0,
            ),
            "use_weights": False,
        },
        "cand_B_strong_reg": {
            "params": dict(
                n_estimators=200,
                max_depth=4,
                min_child_weight=10,
                learning_rate=0.07,
                subsample=0.75,
                colsample_bytree=0.7,
                gamma=0.5,
                reg_alpha=1.0,
                reg_lambda=5.0,
            ),
            "use_weights": False,
        },
        "cand_C_mod_reg_weighted": {
            "params": dict(
                n_estimators=200,
                max_depth=5,
                min_child_weight=5,
                learning_rate=0.07,
                subsample=0.8,
                colsample_bytree=0.8,
                gamma=0.2,
                reg_alpha=0.5,
                reg_lambda=2.0,
            ),
            "use_weights": True,
        },
        "cand_D_depth6_reg": {
            "params": dict(
                n_estimators=200,
                max_depth=6,
                min_child_weight=4,
                learning_rate=0.07,
                subsample=0.8,
                colsample_bytree=0.75,
                gamma=0.2,
                reg_alpha=0.5,
                reg_lambda=3.0,
            ),
            "use_weights": False,
        },
    }

    val_results = {}
    for name, cfg in candidates.items():
        print(f"Tuning {name}...", flush=True)
        t0 = time.perf_counter()
        clf = XGBClassifier(
            **cfg["params"],
            objective="multi:softprob",
            eval_metric="mlogloss",
            early_stopping_rounds=15,
            tree_method="hist",
            n_jobs=4,
            random_state=42,
        )
        sw = make_capped_weights(y_tr, cap=10.0) if cfg["use_weights"] else None
        clf.fit(X_tr, y_tr, sample_weight=sw, eval_set=[(X_val, y_val)], verbose=False)
        tr_pred = clf.predict(X_tr)
        val_pred = clf.predict(X_val)
        tr_acc = float(accuracy_score(y_tr, tr_pred))
        val_m = compute_metrics(y_val, val_pred, class_names)
        val_results[name] = {
            "best_iteration": int(getattr(clf, "best_iteration", cfg["params"]["n_estimators"])),
            "train_accuracy": round(tr_acc, 6),
            "val_accuracy": val_m["accuracy"],
            "train_val_gap": round(tr_acc - val_m["accuracy"], 6),
            "val_macro_f1": val_m["macro_f1"],
            "val_weighted_f1": val_m["weighted_f1"],
            "val_benign_fpr": val_m["benign_fpr"],
            "elapsed_s": round(time.perf_counter() - t0, 2),
        }

    # Select best candidate on validation Macro F1 (subject to benign_fpr <= 0.002)
    eligible = [
        (n, r) for n, r in val_results.items() if r["val_benign_fpr"] <= 0.002
    ] or list(val_results.items())
    best_name, best_val = max(eligible, key=lambda kv: kv[1]["val_macro_f1"])
    best_cfg = candidates[best_name]
    best_n_est = max(50, best_val["best_iteration"] + 1)

    # 2. Refit best candidate on 160k train_full (with 10% internal early-stopping val) & evaluate on 40k final test
    imp_final = SimpleImputer(strategy="median")
    scl_final = StandardScaler()
    X_tf = scl_final.fit_transform(imp_final.fit_transform(X_train_full_raw)).astype(np.float32)
    X_te = scl_final.transform(imp_final.transform(X_test_raw)).astype(np.float32)

    final_params = dict(best_cfg["params"])
    final_params["n_estimators"] = best_n_est
    print(f"Refitting selected {best_name} (n_estimators={best_n_est})...", flush=True)
    cand_clf = XGBClassifier(
        **final_params,
        objective="multi:softprob",
        eval_metric="mlogloss",
        tree_method="hist",
        n_jobs=4,
        random_state=42,
    )
    sw_full = make_capped_weights(y_train_full, cap=10.0) if best_cfg["use_weights"] else None
    cand_clf.fit(X_tf, y_train_full, sample_weight=sw_full, verbose=False)

    # Save candidate separately (never overwrite active_model.joblib!)
    cand_bundle = {
        "model": cand_clf,
        "imputer": imp_final,
        "scaler": scl_final,
        "label_encoder": active_le,
        "feature_columns": feature_cols,
        "metadata": {
            "model_name": best_name,
            "algorithm": "xgboost",
            "hyperparameters": final_params,
            "use_weights": best_cfg["use_weights"],
            "feature_count": len(feature_cols),
        },
    }
    joblib.dump(cand_bundle, CANDIDATE_PATH)

    # Evaluate active_model.joblib on exact X_test_raw
    X_te_active = active_bundle["scaler"].transform(active_bundle["imputer"].transform(X_test_raw)).astype(np.float32)
    active_pred_test = active_bundle["model"].predict(X_te_active)
    cand_pred_test = cand_clf.predict(X_te)

    active_test_metrics = compute_metrics(y_test, active_pred_test, class_names)
    cand_test_metrics = compute_metrics(y_test, cand_pred_test, class_names)

    # Also compute train accuracy for overfitting gap comparison
    X_tf_active = active_bundle["scaler"].transform(active_bundle["imputer"].transform(X_train_full_raw)).astype(np.float32)
    active_train_acc = float(accuracy_score(y_train_full, active_bundle["model"].predict(X_tf_active)))
    cand_train_acc = float(accuracy_score(y_train_full, cand_clf.predict(X_tf)))

    # 3. Capture-day LODO comparison (Tuesday unseen Patator, Thursday high-FPR, Monday BENIGN-only)
    lodo_comparison = {}
    for held_out_day in ("Monday", "Tuesday", "Thursday"):
        print(f"Running LODO {held_out_day}...", flush=True)
        train_files = [
            RAW_CVE_DIR / fn
            for d, flist in DAY_FILES.items()
            if d != held_out_day
            for fn in flist
        ]
        test_files = [RAW_CVE_DIR / fn for fn in DAY_FILES[held_out_day]]
        df_tr_day, _ = load_csv_datasets_stratified(train_files, target_column="Label", max_rows=100000)
        le_day = LabelEncoder()
        y_day_tr = le_day.fit_transform(df_tr_day["Label"].astype(str).str.strip())
        X_day_tr_raw = df_tr_day[feature_cols].replace([np.inf, -np.inf], np.nan).astype(np.float32)
        del df_tr_day
        gc.collect()

        imp_d = SimpleImputer(strategy="median")
        scl_d = StandardScaler()
        X_day_tr = scl_d.fit_transform(imp_d.fit_transform(X_day_tr_raw)).astype(np.float32)

        # Baseline unregularized config (matching active_model.joblib)
        base_d = XGBClassifier(
            n_estimators=150,
            max_depth=8,
            learning_rate=0.1,
            objective="multi:softprob",
            eval_metric="mlogloss",
            tree_method="hist",
            n_jobs=4,
            random_state=42,
        )
        base_d.fit(X_day_tr, y_day_tr, verbose=False)

        # Winning regularized config
        reg_d = XGBClassifier(
            **final_params,
            objective="multi:softprob",
            eval_metric="mlogloss",
            tree_method="hist",
            n_jobs=4,
            random_state=42,
        )
        sw_d = make_capped_weights(y_day_tr, cap=10.0) if best_cfg["use_weights"] else None
        reg_d.fit(X_day_tr, y_day_tr, sample_weight=sw_d, verbose=False)

        benign_idx_d = int(le_day.transform(["BENIGN"])[0])
        b_total = 0
        b_fp_base = 0
        b_fp_reg = 0
        att_total = 0
        att_tp_base = 0
        att_tp_reg = 0

        for tf in test_files:
            for chunk in pd.read_csv(tf, chunksize=100000, low_memory=False):
                chunk.columns = [c.strip() for c in chunk.columns]
                lbls = chunk["Label"].astype(str).str.strip().to_numpy()
                Xc = scl_d.transform(
                    imp_d.transform(chunk[feature_cols].replace([np.inf, -np.inf], np.nan).astype(np.float32))
                ).astype(np.float32)
                p_base = base_d.predict(Xc)
                p_reg = reg_d.predict(Xc)

                is_b = lbls == "BENIGN"
                b_total += int(np.sum(is_b))
                b_fp_base += int(np.sum(is_b & (p_base != benign_idx_d)))
                b_fp_reg += int(np.sum(is_b & (p_reg != benign_idx_d)))

                is_a = ~is_b
                att_total += int(np.sum(is_a))
                att_tp_base += int(np.sum(is_a & (p_base != benign_idx_d)))
                att_tp_reg += int(np.sum(is_a & (p_reg != benign_idx_d)))

        lodo_comparison[held_out_day] = {
            "benign_total": b_total,
            "baseline_benign_fpr": round(b_fp_base / b_total, 6) if b_total else 0.0,
            "regularized_benign_fpr": round(b_fp_reg / b_total, 6) if b_total else 0.0,
            "attack_total": att_total,
            "baseline_binary_unseen_recall": round(att_tp_base / att_total, 6) if att_total else None,
            "regularized_binary_unseen_recall": round(att_tp_reg / att_total, 6) if att_total else None,
        }

    report = {
        "elapsed_total_s": round(time.perf_counter() - t_all, 2),
        "validation_tuning": val_results,
        "selected_candidate": best_name,
        "selected_hyperparameters": final_params,
        "selected_use_weights": best_cfg["use_weights"],
        "candidate_path": str(CANDIDATE_PATH),
        "holdout_40k_comparison": {
            "active_train_acc": round(active_train_acc, 6),
            "active_test_acc": active_test_metrics["accuracy"],
            "active_overfit_gap": round(active_train_acc - active_test_metrics["accuracy"], 6),
            "candidate_train_acc": round(cand_train_acc, 6),
            "candidate_test_acc": cand_test_metrics["accuracy"],
            "candidate_overfit_gap": round(cand_train_acc - cand_test_metrics["accuracy"], 6),
            "active": active_test_metrics,
            "candidate": cand_test_metrics,
        },
        "lodo_comparison": lodo_comparison,
    }
    out_json = OUT_DIR / "xgb_generalization_results.json"
    out_json.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"Wrote {out_json}")


if __name__ == "__main__":
    main()
