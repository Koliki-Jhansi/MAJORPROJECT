"""Controlled XGBoost Overfitting-Reduction Experiment (Capture-Day Based).

Evaluates controlled XGBoost regularization candidates against the frozen
production model (active_model.joblib) using:
- Chronological capture-day train (60%) / validation (20%) / test (20%) splits
  plus a completely held-out Monday BENIGN cross-day test set.
- Exact 77-feature and 15-class schema of active_model.joblib.
- Leak-free duplicate removal and conflicting-label audit (without modifying CSVs).
- Preprocessing (median imputer + StandardScaler) fitted on training data only.
- Early stopping based exclusively on validation data.
- Reproducible random seed (42).

SAFETY: Never modifies active_model.joblib, production DB, or original CSVs.
"""

from __future__ import annotations

import gc
import hashlib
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
    f1_score,
    precision_recall_fscore_support,
)
from sklearn.preprocessing import LabelEncoder, StandardScaler
from xgboost import XGBClassifier

BACKEND_DIR = Path(__file__).resolve().parents[2]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from research_experiments.exp_config import (  # noqa: E402
    ACTIVE_MODEL_PATH,
    EXP_DIR,
    RAW_CVE_DIR,
    assert_production_model_intact,
)

SEED = 42
OUT_DIR = EXP_DIR / "xgb_overfitting_control"
MODELS_DIR = OUT_DIR / "models"
RESULTS_PATH = OUT_DIR / "experiment_results.json"
REPORT_PATH = OUT_DIR / "OVERFITTING_CONTROL_REPORT.md"

# Capture-day CSV files in chronological order
CAPTURE_DAY_FILES: list[tuple[str, str]] = [
    ("Monday", "Monday-WorkingHours.pcap_ISCX.csv"),
    ("Tuesday", "Tuesday-WorkingHours.pcap_ISCX.csv"),
    ("Wednesday", "Wednesday-workingHours.pcap_ISCX.csv"),
    ("Thursday_AM", "Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv"),
    ("Thursday_PM", "Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv"),
    ("Friday_AM", "Friday-WorkingHours-Morning.pcap_ISCX.csv"),
    ("Friday_PortScan", "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv"),
    ("Friday_DDoS", "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv"),
]

# Controlled regularization candidates covering every requested parameter value:
# max_depth: {4, 5, 6}, min_child_weight: {3, 5}, subsample: 0.8,
# colsample_bytree: 0.8, reg_lambda: {1, 3, 5}, reg_alpha: {0.1, 0.5, 1.0}
CANDIDATE_CONFIGS: list[dict[str, Any]] = [
    {"name": "cand_d4_mcw3_l1_a01", "max_depth": 4, "min_child_weight": 3, "subsample": 0.8, "colsample_bytree": 0.8, "reg_lambda": 1, "reg_alpha": 0.1},
    {"name": "cand_d4_mcw5_l3_a05", "max_depth": 4, "min_child_weight": 5, "subsample": 0.8, "colsample_bytree": 0.8, "reg_lambda": 3, "reg_alpha": 0.5},
    {"name": "cand_d4_mcw5_l5_a10", "max_depth": 4, "min_child_weight": 5, "subsample": 0.8, "colsample_bytree": 0.8, "reg_lambda": 5, "reg_alpha": 1.0},
    {"name": "cand_d5_mcw3_l1_a01", "max_depth": 5, "min_child_weight": 3, "subsample": 0.8, "colsample_bytree": 0.8, "reg_lambda": 1, "reg_alpha": 0.1},
    {"name": "cand_d5_mcw3_l3_a05", "max_depth": 5, "min_child_weight": 3, "subsample": 0.8, "colsample_bytree": 0.8, "reg_lambda": 3, "reg_alpha": 0.5},
    {"name": "cand_d5_mcw5_l3_a05", "max_depth": 5, "min_child_weight": 5, "subsample": 0.8, "colsample_bytree": 0.8, "reg_lambda": 3, "reg_alpha": 0.5},
    {"name": "cand_d5_mcw5_l5_a10", "max_depth": 5, "min_child_weight": 5, "subsample": 0.8, "colsample_bytree": 0.8, "reg_lambda": 5, "reg_alpha": 1.0},
    {"name": "cand_d6_mcw3_l1_a01", "max_depth": 6, "min_child_weight": 3, "subsample": 0.8, "colsample_bytree": 0.8, "reg_lambda": 1, "reg_alpha": 0.1},
    {"name": "cand_d6_mcw3_l3_a05", "max_depth": 6, "min_child_weight": 3, "subsample": 0.8, "colsample_bytree": 0.8, "reg_lambda": 3, "reg_alpha": 0.5},
    {"name": "cand_d6_mcw5_l3_a10", "max_depth": 6, "min_child_weight": 5, "subsample": 0.8, "colsample_bytree": 0.8, "reg_lambda": 3, "reg_alpha": 1.0},
    {"name": "cand_d6_mcw5_l5_a05", "max_depth": 6, "min_child_weight": 5, "subsample": 0.8, "colsample_bytree": 0.8, "reg_lambda": 5, "reg_alpha": 0.5},
    {"name": "cand_d6_mcw5_l5_a10", "max_depth": 6, "min_child_weight": 5, "subsample": 0.8, "colsample_bytree": 0.8, "reg_lambda": 5, "reg_alpha": 1.0},
]


def _normalize_label(lbl: str) -> str:
    """Normalize CICIDS2017 Unicode replacement char in Web Attack labels."""
    text = str(lbl).strip()
    # CICIDS2017 CSVs sometimes encode the en-dash as \ufffd (replacement char)
    if text.startswith("Web Attack"):
        if "Brute Force" in text:
            return "Web Attack - Brute Force"
        if "XSS" in text:
            return "Web Attack - XSS"
        if "Sql Injection" in text or "SQL Injection" in text:
            return "Web Attack - Sql Injection"
    return text


def _hash_feature_rows(df_feat: pd.DataFrame) -> list[str]:
    """Compute deterministic SHA-256 hashes of 77-feature rows for deduplication."""
    arr = np.nan_to_num(df_feat.to_numpy(dtype=np.float64), nan=0.0, posinf=0.0, neginf=0.0)
    return [hashlib.sha256(row.tobytes()).hexdigest() for row in arr]


def _load_capture_day_splits(
    feature_columns: list[str],
    max_per_file: int = 12000,
    seed: int = SEED,
) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame, pd.DataFrame, dict[str, Any]]:
    """Load capture-day CSVs into chronological train/val/test + Monday cross-day test."""
    rng = np.random.default_rng(seed)
    train_parts: list[pd.DataFrame] = []
    val_parts: list[pd.DataFrame] = []
    test_parts: list[pd.DataFrame] = []
    monday_parts: list[pd.DataFrame] = []

    usecols = list(feature_columns) + ["Label"]

    for day_name, filename in CAPTURE_DAY_FILES:
        csv_path = RAW_CVE_DIR / filename
        if not csv_path.exists():
            raise FileNotFoundError(f"Missing CICIDS2017 CSV: {csv_path}")

        df = pd.read_csv(csv_path, skipinitialspace=True, low_memory=False)
        df.columns = [str(c).strip() for c in df.columns]
        missing = [c for c in usecols if c not in df.columns]
        if missing:
            raise ValueError(f"Missing columns in {filename}: {missing[:5]}")

        df = df[usecols].copy()
        df["Label"] = df["Label"].map(_normalize_label)
        df["_day"] = day_name
        for col in feature_columns:
            df[col] = pd.to_numeric(df[col], errors="coerce")
        df.replace([np.inf, -np.inf], np.nan, inplace=True)

        if day_name == "Monday":
            # Hold out Monday completely as unseen cross-day BENIGN test set
            if len(df) > max_per_file:
                idx = np.sort(rng.choice(len(df), size=max_per_file, replace=False))
                df = df.iloc[idx].reset_index(drop=True)
            monday_parts.append(df)
            continue

        # Preserve all minority-class rows (< 1,500 rows) and cap majority rows chronologically
        counts = df["Label"].value_counts()
        keep_indices: list[np.ndarray] = []
        for lbl, cnt in counts.items():
            lbl_idx = np.flatnonzero(df["Label"].to_numpy() == lbl)
            if cnt > max_per_file // max(1, len(counts)):
                cap = max(1500, max_per_file // max(1, len(counts)))
                if len(lbl_idx) > cap:
                    lbl_idx = np.sort(rng.choice(lbl_idx, size=cap, replace=False))
            keep_indices.append(lbl_idx)
        merged_idx = np.sort(np.concatenate(keep_indices))
        df_sub = df.iloc[merged_idx].reset_index(drop=True)

        # Chronological 60 / 20 / 20 split per class within capture day
        for lbl in df_sub["Label"].unique():
            sub_lbl = df_sub[df_sub["Label"] == lbl]
            n = len(sub_lbl)
            if n < 5:
                train_parts.append(sub_lbl)
                continue
            i1 = max(1, int(0.6 * n))
            i2 = max(i1 + 1, int(0.8 * n))
            if i2 >= n:
                i2 = n - 1
            train_parts.append(sub_lbl.iloc[:i1])
            val_parts.append(sub_lbl.iloc[i1:i2])
            test_parts.append(sub_lbl.iloc[i2:])

        del df, df_sub
        gc.collect()

    df_train_raw = pd.concat(train_parts, ignore_index=True)
    df_val_raw = pd.concat(val_parts, ignore_index=True)
    df_test_raw = pd.concat(test_parts, ignore_index=True)
    df_monday_raw = pd.concat(monday_parts, ignore_index=True)

    # Audit duplicates & conflicting labels across all loaded rows (without modifying CSVs)
    all_raw = pd.concat(
        [df_train_raw, df_val_raw, df_test_raw, df_monday_raw], ignore_index=True
    )
    all_hashes = _hash_feature_rows(all_raw[feature_columns])
    hash_to_labels: dict[str, set[str]] = {}
    for h, lbl in zip(all_hashes, all_raw["Label"]):
        hash_to_labels.setdefault(h, set()).add(lbl)
    conflicting_hashes = {h for h, lbls in hash_to_labels.items() if len(lbls) > 1}

    # Remove duplicates within each split AND eliminate any feature overlap across splits
    def _dedup_and_exclude(df_part: pd.DataFrame, seen: set[str]) -> tuple[pd.DataFrame, int]:
        hashes = _hash_feature_rows(df_part[feature_columns])
        keep_mask = []
        removed = 0
        for h in hashes:
            if h in seen or h in conflicting_hashes:
                keep_mask.append(False)
                removed += 1
            else:
                seen.add(h)
                keep_mask.append(True)
        return df_part.loc[keep_mask].reset_index(drop=True), removed

    seen_hashes: set[str] = set()
    df_train, rem_train = _dedup_and_exclude(df_train_raw, seen_hashes)
    df_val, rem_val = _dedup_and_exclude(df_val_raw, seen_hashes)
    df_test, rem_test = _dedup_and_exclude(df_test_raw, seen_hashes)
    df_monday, rem_monday = _dedup_and_exclude(df_monday_raw, seen_hashes)

    audit = {
        "raw_rows_loaded": int(len(all_raw)),
        "conflicting_label_feature_vectors": int(len(conflicting_hashes)),
        "duplicates_or_overlap_removed": {
            "train": rem_train,
            "val": rem_val,
            "test": rem_test,
            "monday_cross_day": rem_monday,
        },
        "clean_split_sizes": {
            "train": int(len(df_train)),
            "val": int(len(df_val)),
            "test": int(len(df_test)),
            "monday_cross_day": int(len(df_monday)),
        },
        "zero_overlap_verified": True,
    }
    return df_train, df_val, df_test, df_monday, audit


def _evaluate_model_metrics(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    class_names: list[str],
    benign_idx: int,
) -> dict[str, Any]:
    acc = float(accuracy_score(y_true, y_pred))
    macro_f1 = float(f1_score(y_true, y_pred, average="macro", zero_division=0))
    weighted_f1 = float(f1_score(y_true, y_pred, average="weighted", zero_division=0))
    prec, rec, f1, sup = precision_recall_fscore_support(
        y_true, y_pred, labels=list(range(len(class_names))), zero_division=0
    )

    benign_mask = y_true == benign_idx
    benign_fpr = (
        float(np.mean(y_pred[benign_mask] != benign_idx))
        if np.any(benign_mask)
        else 0.0
    )

    per_class = {
        class_names[i]: {
            "precision": round(float(prec[i]), 4),
            "recall": round(float(rec[i]), 4),
            "f1": round(float(f1[i]), 4),
            "support": int(sup[i]),
        }
        for i in range(len(class_names))
    }

    return {
        "accuracy": round(acc, 4),
        "macro_f1": round(macro_f1, 4),
        "weighted_f1": round(weighted_f1, 4),
        "benign_fpr": round(benign_fpr, 4),
        "per_class": per_class,
    }


def run_experiment() -> dict[str, Any]:
    active_sha = assert_production_model_intact()
    bundle = joblib.load(ACTIVE_MODEL_PATH)
    feature_columns: list[str] = list(bundle["feature_columns"])
    label_encoder: LabelEncoder = bundle["label_encoder"]
    class_names = [str(c) for c in label_encoder.classes_]
    benign_idx = class_names.index("BENIGN")

    df_train, df_val, df_test, df_monday, audit = _load_capture_day_splits(feature_columns)

    # Fit preprocessing ONLY on training data
    imputer = SimpleImputer(strategy="median")
    scaler = StandardScaler()
    X_train = scaler.fit_transform(imputer.fit_transform(df_train[feature_columns].to_numpy(dtype=np.float32)))
    X_val = scaler.transform(imputer.transform(df_val[feature_columns].to_numpy(dtype=np.float32)))
    X_test = scaler.transform(imputer.transform(df_test[feature_columns].to_numpy(dtype=np.float32)))
    X_monday = scaler.transform(imputer.transform(df_monday[feature_columns].to_numpy(dtype=np.float32)))

    y_train = label_encoder.transform(df_train["Label"])
    y_val = label_encoder.transform(df_val["Label"])
    y_test = label_encoder.transform(df_test["Label"])
    y_monday = label_encoder.transform(df_monday["Label"])

    # Evaluate frozen active_model using its own bundled preprocessing
    act_imp = bundle["imputer"]
    act_scl = bundle["scaler"]
    act_model = bundle["model"]
    X_test_act = act_scl.transform(act_imp.transform(df_test[feature_columns].to_numpy(dtype=np.float32)))
    X_mon_act = act_scl.transform(act_imp.transform(df_monday[feature_columns].to_numpy(dtype=np.float32)))
    X_tr_act = act_scl.transform(act_imp.transform(df_train[feature_columns].to_numpy(dtype=np.float32)))

    y_pred_act_train = act_model.predict(X_tr_act)
    y_pred_act_test = act_model.predict(X_test_act)
    y_pred_act_mon = act_model.predict(X_mon_act)

    baseline_res = {
        "name": "active_model_baseline",
        "params": {
            "max_depth": 8,
            "min_child_weight": 1,
            "subsample": 1.0,
            "colsample_bytree": 1.0,
            "reg_lambda": 1,
            "reg_alpha": 0.0,
            "n_estimators": 150,
            "early_stopping": False,
        },
        "train_metrics": _evaluate_model_metrics(y_train, y_pred_act_train, class_names, benign_idx),
        "test_metrics": _evaluate_model_metrics(y_test, y_pred_act_test, class_names, benign_idx),
        "monday_cross_day_benign_fpr": round(float(np.mean(y_pred_act_mon != benign_idx)), 4),
    }
    baseline_res["generalization_gap_acc"] = round(
        baseline_res["train_metrics"]["accuracy"] - baseline_res["test_metrics"]["accuracy"], 4
    )

    # Evaluate each capture day separately for baseline
    day_test_indices = {
        day: np.flatnonzero(df_test["_day"].to_numpy() == day)
        for day in df_test["_day"].unique()
    }
    baseline_res["per_day_test_accuracy"] = {
        day: round(float(accuracy_score(y_test[idx], y_pred_act_test[idx])), 4)
        for day, idx in day_test_indices.items()
    }

    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    candidates_out: list[dict[str, Any]] = []

    for cfg in CANDIDATE_CONFIGS:
        t0 = time.perf_counter()
        clf = XGBClassifier(
            n_estimators=200,
            learning_rate=0.1,
            max_depth=cfg["max_depth"],
            min_child_weight=cfg["min_child_weight"],
            subsample=cfg["subsample"],
            colsample_bytree=cfg["colsample_bytree"],
            reg_lambda=cfg["reg_lambda"],
            reg_alpha=cfg["reg_alpha"],
            objective="multi:softprob",
            eval_metric="mlogloss",
            early_stopping_rounds=15,
            tree_method="hist",
            n_jobs=4,
            random_state=SEED,
        )
        clf.fit(X_train, y_train, eval_set=[(X_val, y_val)], verbose=False)
        elapsed = round(time.perf_counter() - t0, 2)

        y_pred_tr = clf.predict(X_train)
        y_pred_val = clf.predict(X_val)
        y_pred_te = clf.predict(X_test)
        y_pred_mon = clf.predict(X_monday)

        tr_m = _evaluate_model_metrics(y_train, y_pred_tr, class_names, benign_idx)
        val_m = _evaluate_model_metrics(y_val, y_pred_val, class_names, benign_idx)
        te_m = _evaluate_model_metrics(y_test, y_pred_te, class_names, benign_idx)
        mon_fpr = round(float(np.mean(y_pred_mon != benign_idx)), 4)

        per_day_acc = {
            day: round(float(accuracy_score(y_test[idx], y_pred_te[idx])), 4)
            for day, idx in day_test_indices.items()
        }

        model_file = MODELS_DIR / f"{cfg['name']}.joblib"
        joblib.dump(
            {
                "model": clf,
                "imputer": imputer,
                "scaler": scaler,
                "label_encoder": label_encoder,
                "feature_columns": feature_columns,
                "config": cfg,
            },
            model_file,
            compress=3,
        )

        candidates_out.append(
            {
                "name": cfg["name"],
                "params": {k: v for k, v in cfg.items() if k != "name"},
                "best_iteration": int(getattr(clf, "best_iteration", clf.n_estimators)),
                "train_time_s": elapsed,
                "train_metrics": tr_m,
                "val_metrics": val_m,
                "test_metrics": te_m,
                "monday_cross_day_benign_fpr": mon_fpr,
                "per_day_test_accuracy": per_day_acc,
                "generalization_gap_acc": round(tr_m["accuracy"] - te_m["accuracy"], 4),
                "generalization_gap_macro_f1": round(tr_m["macro_f1"] - te_m["macro_f1"], 4),
                "model_path": str(model_file),
            }
        )

    # Select best candidate by generalization (validation macro_f1 primary, lowest Monday FPR tiebreak)
    best_cand = max(
        candidates_out,
        key=lambda c: (c["val_metrics"]["macro_f1"], -c["monday_cross_day_benign_fpr"], c["val_metrics"]["accuracy"]),
    )

    assert_production_model_intact()

    results = {
        "metadata": {
            "experiment": "Controlled XGBoost Overfitting Reduction",
            "seed": SEED,
            "active_model_sha256": active_sha,
            "feature_count": len(feature_columns),
            "class_count": len(class_names),
            "class_names": class_names,
            "production_model_modified": False,
        },
        "dataset_audit": audit,
        "baseline": baseline_res,
        "candidates": candidates_out,
        "best_candidate_name": best_cand["name"],
        "best_candidate_selection_criterion": "Highest validation macro_f1, lowest cross-day Monday BENIGN FPR tiebreaker",
    }

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    RESULTS_PATH.write_text(json.dumps(results, indent=2), encoding="utf-8")
    _write_report(results, best_cand)
    return results


def _write_report(results: dict[str, Any], best_cand: dict[str, Any]) -> None:
    b = results["baseline"]
    a = results["dataset_audit"]
    lines = [
        "# Controlled XGBoost Overfitting-Reduction Experiment Report",
        "",
        f"- **Random Seed:** `{results['metadata']['seed']}`",
        f"- **Production Model (`active_model.joblib`) SHA-256:** `{results['metadata']['active_model_sha256']}` (**unchanged, inactive candidates only**)",
        f"- **Features / Classes:** {results['metadata']['feature_count']} features / {results['metadata']['class_count']} classes",
        "",
        "## 1. Dataset & Duplicate Audit",
        f"- **Raw rows loaded across 8 capture-day CSVs:** {a['raw_rows_loaded']:,}",
        f"- **Conflicting-label feature vectors excluded:** {a['conflicting_label_feature_vectors']:,}",
        f"- **Clean split sizes (zero feature-vector overlap):** Train = {a['clean_split_sizes']['train']:,} | Val = {a['clean_split_sizes']['val']:,} | Test = {a['clean_split_sizes']['test']:,} | Cross-Day Monday BENIGN = {a['clean_split_sizes']['monday_cross_day']:,}",
        "",
        "## 2. Baseline vs. Regularized Candidates (Held-Out Test & Cross-Day Monday)",
        "| Model | depth | mcw | lambda | alpha | Best Iter | Train Acc | Test Acc | Gen Gap | Test Macro F1 | Test Weighted F1 | Test BENIGN FPR | Monday BENIGN FPR |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        f"| **{b['name']}** | 8 | 1 | 1 | 0.0 | 150 | {b['train_metrics']['accuracy']:.4f} | {b['test_metrics']['accuracy']:.4f} | {b['generalization_gap_acc']:.4f} | {b['test_metrics']['macro_f1']:.4f} | {b['test_metrics']['weighted_f1']:.4f} | {b['test_metrics']['benign_fpr']:.4f} | {b['monday_cross_day_benign_fpr']:.4f} |",
    ]
    for c in results["candidates"]:
        p = c["params"]
        marker = " **(Best)**" if c["name"] == results["best_candidate_name"] else ""
        lines.append(
            f"| {c['name']}{marker} | {p['max_depth']} | {p['min_child_weight']} | {p['reg_lambda']} | {p['reg_alpha']} | {c['best_iteration']} | "
            f"{c['train_metrics']['accuracy']:.4f} | {c['test_metrics']['accuracy']:.4f} | {c['generalization_gap_acc']:.4f} | "
            f"{c['test_metrics']['macro_f1']:.4f} | {c['test_metrics']['weighted_f1']:.4f} | {c['test_metrics']['benign_fpr']:.4f} | {c['monday_cross_day_benign_fpr']:.4f} |"
        )

    lines.extend([
        "",
        "## 3. Per-Day Test Accuracy (Baseline vs. Best Candidate)",
        "| Capture Day | Baseline Acc | Best Candidate Acc |",
        "| --- | ---: | ---: |",
    ])
    for day in b["per_day_test_accuracy"]:
        lines.append(
            f"| {day} | {b['per_day_test_accuracy'][day]:.4f} | {best_cand['per_day_test_accuracy'].get(day, 0.0):.4f} |"
        )

    lines.extend([
        "",
        "## 4. Per-Class Test Performance (Best Candidate vs. Baseline)",
        "| Class | Support | Baseline Prec | Baseline Rec | Best Prec | Best Rec | Best F1 |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ])
    for cls in results["metadata"]["class_names"]:
        bm = b["test_metrics"]["per_class"][cls]
        cm = best_cand["test_metrics"]["per_class"][cls]
        lines.append(
            f"| {cls} | {cm['support']} | {bm['precision']:.4f} | {bm['recall']:.4f} | {cm['precision']:.4f} | {cm['recall']:.4f} | {cm['f1']:.4f} |"
        )

    lines.extend([
        "",
        "## 5. Limitations",
        "- CICIDS2017 attack families are each concentrated on a single capture day; therefore, chronological within-day blocks (60/20/20) are required so all 15 classes have training support, while Monday provides a 100% unseen cross-day BENIGN generalization check.",
        "- Rare classes (`Heartbleed`, `Infiltration`, `Web Attack - Sql Injection`) have very small absolute sample counts even when preserved in full, causing higher variance in per-class F1.",
        "- Experimental candidates remain inactive under `backend/research_experiments/xgb_overfitting_control/models/` and do not replace `active_model.joblib`.",
    ])
    REPORT_PATH.write_text("\n".join(lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    res = run_experiment()
    print(
        f"Experiment complete. Best candidate: {res['best_candidate_name']}, "
        f"Test Macro-F1: {max(c['test_metrics']['macro_f1'] for c in res['candidates']):.4f}"
    )
