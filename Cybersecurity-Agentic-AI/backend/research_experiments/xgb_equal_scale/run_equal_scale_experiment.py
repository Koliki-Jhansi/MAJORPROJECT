"""Controlled Equal-Scale (160k) XGBoost Generalization & Weighting Experiment.

Compares:
  1. orig_d8: Original XGBoost config (max_depth=8, unregularized)
  2. reg_d5: Regularized depth-5 candidate (mcw=3, subsample=0.8, colsample=0.8, l1=0.1, l2=1)
  3. reg_d6: Regularized depth-6 candidate (mcw=3, subsample=0.8, colsample=0.8, l1=0.1, l2=1)
  4. reg_d5_weighted: Separate sample-weighting experiment (3x weight on Bot, XSS, Sql Injection)
  5. reg_d6_weighted: Separate sample-weighting experiment (3x weight on Bot, XSS, Sql Injection)

All 5 models are trained on the EXACT SAME duplicate-free 160,000-row training set
with zero feature-vector overlap against validation, stratified test, chronological
test, and cross-day Monday BENIGN test sets.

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
    confusion_matrix,
    f1_score,
    precision_recall_fscore_support,
)
from sklearn.model_selection import train_test_split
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
from research_experiments.xgb_overfitting_control.run_overfitting_control import (  # noqa: E402
    CAPTURE_DAY_FILES,
    _normalize_label,
)

SEED = 42
TARGET_TRAIN_ROWS = 160_000
TARGET_VAL_ROWS = 20_000
TARGET_STRAT_TEST_ROWS = 40_000
OUT_DIR = EXP_DIR / "xgb_equal_scale"
MODELS_DIR = OUT_DIR / "models"
RESULTS_PATH = OUT_DIR / "equal_scale_results.json"
REPORT_PATH = OUT_DIR / "EQUAL_SCALE_REPORT.md"

MINORITY_WEIGHT_CLASSES = ("Bot", "Web Attack - XSS", "Web Attack - Sql Injection")
MINORITY_WEIGHT = 3.0


def _hash_rows(df_feat: pd.DataFrame) -> list[str]:
    arr = np.nan_to_num(df_feat.to_numpy(dtype=np.float64), nan=0.0, posinf=0.0, neginf=0.0)
    return [hashlib.sha256(row.tobytes()).hexdigest() for row in arr]


def _prepare_equal_scale_datasets(
    feature_columns: list[str],
    seed: int = SEED,
) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame, pd.DataFrame, pd.DataFrame, dict[str, Any]]:
    """Build duplicate-free 160k train, 20k val, 40k stratified test, chronological test, and Monday test."""
    rng = np.random.default_rng(seed)
    usecols = list(feature_columns) + ["Label"]

    pool_parts: list[pd.DataFrame] = []
    chrono_test_parts: list[pd.DataFrame] = []
    monday_parts: list[pd.DataFrame] = []

    for day_name, filename in CAPTURE_DAY_FILES:
        csv_path = RAW_CVE_DIR / filename
        df = pd.read_csv(csv_path, skipinitialspace=True, low_memory=False)
        df.columns = [str(c).strip() for c in df.columns]
        df = df[usecols].copy()
        df["Label"] = df["Label"].map(_normalize_label)
        df["_day"] = day_name
        for col in feature_columns:
            df[col] = pd.to_numeric(df[col], errors="coerce")
        df.replace([np.inf, -np.inf], np.nan, inplace=True)

        if day_name == "Monday":
            if len(df) > 15_000:
                idx = np.sort(rng.choice(len(df), size=15_000, replace=False))
                df = df.iloc[idx].reset_index(drop=True)
            monday_parts.append(df)
            continue

        # Cap majority classes per file (~75k total per file) while preserving ALL minority rows
        counts = df["Label"].value_counts()
        keep_idx: list[np.ndarray] = []
        for lbl, cnt in counts.items():
            lbl_idx = np.flatnonzero(df["Label"].to_numpy() == lbl)
            cap = 75_000 // max(1, len(counts))
            if cnt > max(12_000, cap):
                lbl_idx = np.sort(rng.choice(lbl_idx, size=max(12_000, cap), replace=False))
            keep_idx.append(lbl_idx)
        df_sub = df.iloc[np.sort(np.concatenate(keep_idx))].reset_index(drop=True)

        # Carve out final 15% chronologically per class for chronological evaluation;
        # keep first 85% in pool for 160k stratified train / val / stratified test
        for lbl in df_sub["Label"].unique():
            sub_lbl = df_sub[df_sub["Label"] == lbl]
            n = len(sub_lbl)
            if n < 10:
                pool_parts.append(sub_lbl)
                continue
            cut = int(0.85 * n)
            pool_parts.append(sub_lbl.iloc[:cut])
            chrono_test_parts.append(sub_lbl.iloc[cut:])

        del df, df_sub
        gc.collect()

    df_pool_raw = pd.concat(pool_parts, ignore_index=True)
    df_chrono_raw = pd.concat(chrono_test_parts, ignore_index=True)
    df_monday_raw = pd.concat(monday_parts, ignore_index=True)

    # Global duplicate & conflicting-label audit
    all_df = pd.concat([df_pool_raw, df_chrono_raw, df_monday_raw], ignore_index=True)
    all_hashes = _hash_rows(all_df[feature_columns])
    hash_labels: dict[str, set[str]] = {}
    for h, lbl in zip(all_hashes, all_df["Label"]):
        hash_labels.setdefault(h, set()).add(lbl)
    conflicting_hashes = {h for h, s in hash_labels.items() if len(s) > 1}

    seen: set[str] = set()

    def _dedup(df_part: pd.DataFrame) -> tuple[pd.DataFrame, int]:
        hashes = _hash_rows(df_part[feature_columns])
        keep = []
        removed = 0
        for h in hashes:
            if h in seen or h in conflicting_hashes:
                keep.append(False)
                removed += 1
            else:
                seen.add(h)
                keep.append(True)
        df_clean = df_part.loc[keep].reset_index(drop=True)
        df_clean["_hash"] = [h for h, k in zip(hashes, keep) if k]
        return df_clean, removed

    # Deduplicate held-out chronological & Monday sets first so pool has zero overlap with them
    df_chrono, rem_chrono = _dedup(df_chrono_raw)
    df_monday, rem_monday = _dedup(df_monday_raw)
    df_pool, rem_pool = _dedup(df_pool_raw)

    # Split pool into stratified test (40k) + train/val pool, then 160k train + 20k val
    total_needed = TARGET_TRAIN_ROWS + TARGET_VAL_ROWS + TARGET_STRAT_TEST_ROWS
    if len(df_pool) < total_needed:
        raise RuntimeError(f"Deduplicated pool ({len(df_pool)}) < required ({total_needed})")

    if len(df_pool) > total_needed:
        # Stratified downsample to exact total_needed while preserving rare classes
        _, df_pool = train_test_split(
            df_pool,
            test_size=total_needed,
            stratify=df_pool["Label"],
            random_state=seed,
        )
        df_pool = df_pool.reset_index(drop=True)

    df_train_val, df_strat_test = train_test_split(
        df_pool,
        test_size=TARGET_STRAT_TEST_ROWS,
        stratify=df_pool["Label"],
        random_state=seed,
    )
    df_train, df_val = train_test_split(
        df_train_val,
        test_size=TARGET_VAL_ROWS,
        stratify=df_train_val["Label"],
        random_state=seed,
    )

    df_train = df_train.reset_index(drop=True)
    df_val = df_val.reset_index(drop=True)
    df_strat_test = df_strat_test.reset_index(drop=True)

    # Explicit zero-overlap verification
    h_tr = set(df_train["_hash"])
    h_va = set(df_val["_hash"])
    h_st = set(df_strat_test["_hash"])
    h_ch = set(df_chrono["_hash"])
    h_mo = set(df_monday["_hash"])
    assert len(h_tr & h_va) == 0
    assert len(h_tr & h_st) == 0
    assert len(h_tr & h_ch) == 0
    assert len(h_tr & h_mo) == 0

    audit = {
        "conflicting_label_hashes_excluded": len(conflicting_hashes),
        "duplicates_removed": {"pool": rem_pool, "chrono_test": rem_chrono, "monday": rem_monday},
        "split_sizes": {
            "train": len(df_train),
            "val": len(df_val),
            "stratified_test": len(df_strat_test),
            "chronological_test": len(df_chrono),
            "monday_cross_day": len(df_monday),
        },
        "zero_overlap_verified": True,
    }
    return df_train, df_val, df_strat_test, df_chrono, df_monday, audit


def _eval_split(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    class_names: list[str],
    benign_idx: int,
) -> dict[str, Any]:
    prec, rec, f1, sup = precision_recall_fscore_support(
        y_true, y_pred, labels=list(range(len(class_names))), zero_division=0
    )
    benign_mask = y_true == benign_idx
    benign_fpr = float(np.mean(y_pred[benign_mask] != benign_idx)) if np.any(benign_mask) else 0.0
    cm = confusion_matrix(y_true, y_pred, labels=list(range(len(class_names))))
    return {
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "macro_f1": round(float(f1_score(y_true, y_pred, average="macro", zero_division=0)), 4),
        "weighted_f1": round(float(f1_score(y_true, y_pred, average="weighted", zero_division=0)), 4),
        "benign_fpr": round(benign_fpr, 4),
        "per_class": {
            class_names[i]: {
                "precision": round(float(prec[i]), 4),
                "recall": round(float(rec[i]), 4),
                "f1": round(float(f1[i]), 4),
                "support": int(sup[i]),
            }
            for i in range(len(class_names))
        },
        "confusion_matrix": cm.tolist(),
    }


def run_experiment() -> dict[str, Any]:
    active_sha = assert_production_model_intact()
    bundle = joblib.load(ACTIVE_MODEL_PATH)
    feature_columns: list[str] = list(bundle["feature_columns"])
    label_encoder: LabelEncoder = bundle["label_encoder"]
    class_names = [str(c) for c in label_encoder.classes_]
    benign_idx = class_names.index("BENIGN")

    df_train, df_val, df_strat, df_chrono, df_monday, audit = _prepare_equal_scale_datasets(feature_columns)

    # Fit preprocessing ONLY on the 160,000-row training set
    imputer = SimpleImputer(strategy="median")
    scaler = StandardScaler()
    X_train = scaler.fit_transform(imputer.fit_transform(df_train[feature_columns].to_numpy(dtype=np.float32)))
    X_val = scaler.transform(imputer.transform(df_val[feature_columns].to_numpy(dtype=np.float32)))
    X_strat = scaler.transform(imputer.transform(df_strat[feature_columns].to_numpy(dtype=np.float32)))
    X_chrono = scaler.transform(imputer.transform(df_chrono[feature_columns].to_numpy(dtype=np.float32)))
    X_monday = scaler.transform(imputer.transform(df_monday[feature_columns].to_numpy(dtype=np.float32)))

    y_train = label_encoder.transform(df_train["Label"])
    y_val = label_encoder.transform(df_val["Label"])
    y_strat = label_encoder.transform(df_strat["Label"])
    y_chrono = label_encoder.transform(df_chrono["Label"])

    # Sample weights for separate minority-weighting experiment
    minority_indices = {class_names.index(c) for c in MINORITY_WEIGHT_CLASSES}
    sample_weights = np.where(np.isin(y_train, list(minority_indices)), MINORITY_WEIGHT, 1.0).astype(np.float32)

    specs = [
        {
            "name": "orig_d8",
            "group": "unweighted",
            "weighted": False,
            "params": {
                "n_estimators": 150,
                "max_depth": 8,
                "min_child_weight": 1,
                "subsample": 1.0,
                "colsample_bytree": 1.0,
                "reg_lambda": 1.0,
                "reg_alpha": 0.0,
                "learning_rate": 0.1,
            },
            "early_stopping": False,
        },
        {
            "name": "reg_d5",
            "group": "unweighted",
            "weighted": False,
            "params": {
                "n_estimators": 200,
                "max_depth": 5,
                "min_child_weight": 3,
                "subsample": 0.8,
                "colsample_bytree": 0.8,
                "reg_lambda": 1.0,
                "reg_alpha": 0.1,
                "learning_rate": 0.1,
            },
            "early_stopping": True,
        },
        {
            "name": "reg_d6",
            "group": "unweighted",
            "weighted": False,
            "params": {
                "n_estimators": 200,
                "max_depth": 6,
                "min_child_weight": 3,
                "subsample": 0.8,
                "colsample_bytree": 0.8,
                "reg_lambda": 1.0,
                "reg_alpha": 0.1,
                "learning_rate": 0.1,
            },
            "early_stopping": True,
        },
        {
            "name": "reg_d5_weighted",
            "group": "weighted",
            "weighted": True,
            "params": {
                "n_estimators": 200,
                "max_depth": 5,
                "min_child_weight": 3,
                "subsample": 0.8,
                "colsample_bytree": 0.8,
                "reg_lambda": 1.0,
                "reg_alpha": 0.1,
                "learning_rate": 0.1,
            },
            "early_stopping": True,
        },
        {
            "name": "reg_d6_weighted",
            "group": "weighted",
            "weighted": True,
            "params": {
                "n_estimators": 200,
                "max_depth": 6,
                "min_child_weight": 3,
                "subsample": 0.8,
                "colsample_bytree": 0.8,
                "reg_lambda": 1.0,
                "reg_alpha": 0.1,
                "learning_rate": 0.1,
            },
            "early_stopping": True,
        },
    ]

    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    models_out: list[dict[str, Any]] = []

    for spec in specs:
        t0 = time.perf_counter()
        p = spec["params"]
        clf = XGBClassifier(
            **p,
            objective="multi:softprob",
            eval_metric="mlogloss",
            early_stopping_rounds=15 if spec["early_stopping"] else None,
            tree_method="hist",
            n_jobs=4,
            random_state=SEED,
        )
        fit_kwargs: dict[str, Any] = {}
        if spec["weighted"]:
            fit_kwargs["sample_weight"] = sample_weights
        if spec["early_stopping"]:
            fit_kwargs["eval_set"] = [(X_val, y_val)]
            fit_kwargs["verbose"] = False

        clf.fit(X_train, y_train, **fit_kwargs)
        elapsed = round(time.perf_counter() - t0, 2)

        y_pred_tr = clf.predict(X_train)
        y_pred_val = clf.predict(X_val)
        y_pred_st = clf.predict(X_strat)
        y_pred_ch = clf.predict(X_chrono)
        y_pred_mo = clf.predict(X_monday)

        tr_m = _eval_split(y_train, y_pred_tr, class_names, benign_idx)
        val_m = _eval_split(y_val, y_pred_val, class_names, benign_idx)
        st_m = _eval_split(y_strat, y_pred_st, class_names, benign_idx)
        ch_m = _eval_split(y_chrono, y_pred_ch, class_names, benign_idx)
        mo_fpr = round(float(np.mean(y_pred_mo != benign_idx)), 4)

        # Strip confusion matrices from train/val to keep JSON compact; keep full CM for test splits
        tr_m.pop("confusion_matrix", None)
        val_m.pop("confusion_matrix", None)

        model_file = MODELS_DIR / f"{spec['name']}.joblib"
        joblib.dump(
            {
                "model": clf,
                "imputer": imputer,
                "scaler": scaler,
                "label_encoder": label_encoder,
                "feature_columns": feature_columns,
                "spec": spec,
            },
            model_file,
            compress=3,
        )

        models_out.append(
            {
                "name": spec["name"],
                "group": spec["group"],
                "weighted": spec["weighted"],
                "params": p,
                "best_iteration": int(getattr(clf, "best_iteration", p["n_estimators"])),
                "train_time_s": elapsed,
                "train_metrics": tr_m,
                "val_metrics": val_m,
                "stratified_test_metrics": st_m,
                "chronological_test_metrics": ch_m,
                "monday_cross_day_benign_fpr": mo_fpr,
                "model_path": str(model_file),
            }
        )

    best_model = max(
        models_out,
        key=lambda m: (
            m["stratified_test_metrics"]["macro_f1"],
            m["chronological_test_metrics"]["macro_f1"],
            -m["monday_cross_day_benign_fpr"],
        ),
    )

    assert_production_model_intact()

    results = {
        "metadata": {
            "experiment": "Equal-Scale 160k Controlled XGBoost Generalization & Weighting",
            "seed": SEED,
            "active_model_sha256": active_sha,
            "feature_count": len(feature_columns),
            "class_count": len(class_names),
            "class_names": class_names,
            "minority_weighted_classes": list(MINORITY_WEIGHT_CLASSES),
            "minority_weight": MINORITY_WEIGHT,
            "production_model_modified": False,
        },
        "dataset_audit": audit,
        "models": models_out,
        "best_model_name": best_model["name"],
    }

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    RESULTS_PATH.write_text(json.dumps(results, indent=2), encoding="utf-8")
    _write_report(results, best_model)
    return results


def _write_report(results: dict[str, Any], best_model: dict[str, Any]) -> None:
    a = results["dataset_audit"]
    lines = [
        "# Equal-Scale (160,000-Row) Controlled XGBoost Experiment Report",
        "",
        f"- **Random Seed:** `{results['metadata']['seed']}`",
        f"- **Production Model (`active_model.joblib`) SHA-256:** `{results['metadata']['active_model_sha256']}` (**unchanged, all experimental models inactive**)",
        f"- **Splits (Zero Feature-Vector Overlap Verified):** Train = `{a['split_sizes']['train']:,}` | Val = `{a['split_sizes']['val']:,}` | Stratified Test = `{a['split_sizes']['stratified_test']:,}` | Chronological Test = `{a['split_sizes']['chronological_test']:,}` | Cross-Day Monday = `{a['split_sizes']['monday_cross_day']:,}`",
        f"- **Conflicting-Label Hashes Excluded:** `{a['conflicting_label_hashes_excluded']}`",
        "",
        "## 1. Stratified Test Evaluation (N=40,000, Duplicate-Free)",
        "| Model | Group | Train Acc | Strat Acc | Strat Macro F1 | Strat Weighted F1 | Strat BENIGN FPR | Monday BENIGN FPR |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for m in results["models"]:
        st = m["stratified_test_metrics"]
        mark = " **(Best)**" if m["name"] == results["best_model_name"] else ""
        lines.append(
            f"| {m['name']}{mark} | {m['group']} | {m['train_metrics']['accuracy']:.4f} | {st['accuracy']:.4f} | "
            f"{st['macro_f1']:.4f} | {st['weighted_f1']:.4f} | {st['benign_fpr']:.4f} | {m['monday_cross_day_benign_fpr']:.4f} |"
        )

    lines.extend([
        "",
        "## 2. Chronological Test Evaluation (Unseen Final 15% of Each Capture Day)",
        "| Model | Chrono Acc | Chrono Macro F1 | Chrono Weighted F1 | Chrono BENIGN FPR | Bot Recall | XSS Recall | SQLi Recall |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ])
    for m in results["models"]:
        ch = m["chronological_test_metrics"]
        pc = ch["per_class"]
        lines.append(
            f"| {m['name']} | {ch['accuracy']:.4f} | {ch['macro_f1']:.4f} | {ch['weighted_f1']:.4f} | {ch['benign_fpr']:.4f} | "
            f"{pc['Bot']['recall']:.4f} | {pc['Web Attack - XSS']['recall']:.4f} | {pc['Web Attack - Sql Injection']['recall']:.4f} |"
        )

    lines.extend([
        "",
        "## 3. Stratified Test Minority-Class Recall Comparison",
        "| Model | Bot Prec / Rec | XSS Prec / Rec | SQLi Prec / Rec | Infiltration Prec / Rec | Heartbleed Prec / Rec |",
        "| --- | --- | --- | --- | --- | --- |",
    ])
    for m in results["models"]:
        pc = m["stratified_test_metrics"]["per_class"]
        lines.append(
            f"| {m['name']} | {pc['Bot']['precision']:.4f} / {pc['Bot']['recall']:.4f} | "
            f"{pc['Web Attack - XSS']['precision']:.4f} / {pc['Web Attack - XSS']['recall']:.4f} | "
            f"{pc['Web Attack - Sql Injection']['precision']:.4f} / {pc['Web Attack - Sql Injection']['recall']:.4f} | "
            f"{pc['Infiltration']['precision']:.4f} / {pc['Infiltration']['recall']:.4f} | "
            f"{pc['Heartbleed']['precision']:.4f} / {pc['Heartbleed']['recall']:.4f} |"
        )

    lines.extend([
        "",
        "## 4. Limitations & Remaining Data Leakage Risks",
        "- **Within-Day Burst Correlation:** Although exact 77-feature duplicates are strictly excluded across splits (`zero_overlap_verified=True`), CICIDS2017 flows from the same attack session or burst can still share near-identical timing/byte statistics in stratified splits, which is why chronological evaluation is reported separately.",
        "- **Rare-Class Sample Scarcity:** `Heartbleed` and `Web Attack - Sql Injection` have very few distinct records in CICIDS2017, limiting statistical power.",
        "- **Inactive Status:** All 5 models remain inactive under `backend/research_experiments/xgb_equal_scale/models/`.",
    ])
    REPORT_PATH.write_text("\n".join(lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    res = run_experiment()
    print(f"Equal-scale experiment complete. Best model: {res['best_model_name']}")
