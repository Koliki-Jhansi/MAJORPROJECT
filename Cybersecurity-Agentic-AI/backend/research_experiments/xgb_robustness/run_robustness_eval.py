"""Independent Robustness Evaluation: reg_d6_weighted vs. active_model.

Performs:
1. Capture-session-aware grouped splitting (contiguous capture-burst groups
   per (day, Label) + zero exact feature-vector overlap, documenting that
   MachineLearningCVE omits explicit Flow ID / IP / Timestamp columns).
2. Identical independent test-set comparison of active_model vs. reg_d6_weighted
   (both the equal-scale reg_d6_weighted artifact and a strictly session-grouped
   retrained reg_d6_weighted_grouped model).
3. Minority weight sensitivity sweep: 1x, 2x, 3x, 5x on (Bot, XSS, Sql Injection).
4. Calibration & confidence analysis: Log Loss, multi-class Brier Score,
   Expected Calibration Error (ECE), mean confidence (correct vs. incorrect),
   and high-confidence (>=0.90) error rate.
5. Detailed investigation of Heartbleed, Sql Injection, XSS, and Bot.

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
    log_loss,
    precision_recall_fscore_support,
)
from sklearn.model_selection import StratifiedGroupKFold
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
BURST_GROUP_SIZE = 250
WEIGHT_SWEEP = (1.0, 2.0, 3.0, 5.0)
MINORITY_CLASSES = ("Bot", "Web Attack - XSS", "Web Attack - Sql Injection")
FOCUS_CLASSES = ("Heartbleed", "Web Attack - Sql Injection", "Web Attack - XSS", "Bot")

EQUAL_SCALE_RESULTS = EXP_DIR / "xgb_equal_scale" / "equal_scale_results.json"
EQUAL_SCALE_REG_D6_W = EXP_DIR / "xgb_equal_scale" / "models" / "reg_d6_weighted.joblib"

OUT_DIR = EXP_DIR / "xgb_robustness"
MODELS_DIR = OUT_DIR / "models"
RESULTS_PATH = OUT_DIR / "robustness_results.json"
REPORT_PATH = OUT_DIR / "ROBUSTNESS_REPORT.md"


def _hash_rows(df_feat: pd.DataFrame) -> list[str]:
    arr = np.nan_to_num(df_feat.to_numpy(dtype=np.float64), nan=0.0, posinf=0.0, neginf=0.0)
    return [hashlib.sha256(row.tobytes()).hexdigest() for row in arr]


def _load_session_grouped_splits(
    feature_columns: list[str],
    seed: int = SEED,
) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame, dict[str, Any]]:
    """Build capture-session-aware grouped train / val / test splits with zero feature overlap."""
    rng = np.random.default_rng(seed)
    usecols = list(feature_columns) + ["Label"]
    parts: list[pd.DataFrame] = []
    session_cols_present: list[str] = []

    for day_name, filename in CAPTURE_DAY_FILES:
        csv_path = RAW_CVE_DIR / filename
        df = pd.read_csv(csv_path, skipinitialspace=True, low_memory=False)
        df.columns = [str(c).strip() for c in df.columns]
        if not session_cols_present:
            session_cols_present = [
                c for c in ("Flow ID", "Source IP", "Destination IP", "Timestamp") if c in df.columns
            ]

        df = df[usecols].copy()
        df["Label"] = df["Label"].map(_normalize_label)
        df["_day"] = day_name
        for col in feature_columns:
            df[col] = pd.to_numeric(df[col], errors="coerce")
        df.replace([np.inf, -np.inf], np.nan, inplace=True)

        # Preserve all minority rows; cap majority rows per file (~35k) while preserving chronological order
        counts = df["Label"].value_counts()
        keep_idx: list[np.ndarray] = []
        for lbl, cnt in counts.items():
            lbl_idx = np.flatnonzero(df["Label"].to_numpy() == lbl)
            cap = 35_000 // max(1, len(counts))
            if cnt > max(3_000, cap):
                lbl_idx = np.sort(rng.choice(lbl_idx, size=max(3_000, cap), replace=False))
            keep_idx.append(lbl_idx)
        df_sub = df.iloc[np.sort(np.concatenate(keep_idx))].reset_index(drop=True)

        # Assign contiguous burst/session group IDs per (day, Label)
        group_ids: list[str] = []
        lbl_counters: dict[str, int] = {}
        for lbl in df_sub["Label"]:
            idx_in_lbl = lbl_counters.get(lbl, 0)
            lbl_counters[lbl] = idx_in_lbl + 1
            group_ids.append(f"{day_name}__{lbl}__{idx_in_lbl // BURST_GROUP_SIZE}")
        df_sub["_group"] = group_ids
        parts.append(df_sub)
        del df, df_sub
        gc.collect()

    df_all = pd.concat(parts, ignore_index=True)

    # Remove conflicting-label hashes and exact feature-vector duplicates globally
    all_hashes = _hash_rows(df_all[feature_columns])
    hash_labels: dict[str, set[str]] = {}
    for h, lbl in zip(all_hashes, df_all["Label"]):
        hash_labels.setdefault(h, set()).add(lbl)
    conflicting = {h for h, s in hash_labels.items() if len(s) > 1}

    seen: set[str] = set()
    keep_mask = []
    dup_removed = 0
    for h in all_hashes:
        if h in seen or h in conflicting:
            keep_mask.append(False)
            dup_removed += 1
        else:
            seen.add(h)
            keep_mask.append(True)

    df_clean = df_all.loc[keep_mask].reset_index(drop=True)
    df_clean["_hash"] = [h for h, k in zip(all_hashes, keep_mask) if k]

    # 5-fold StratifiedGroupKFold: fold 0 -> test (20%), fold 1 -> val (20%), folds 2..4 -> train (60%)
    sgkf = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=seed)
    folds = list(sgkf.split(df_clean, df_clean["Label"], df_clean["_group"]))
    test_idx = folds[0][1]
    val_idx = folds[1][1]
    train_idx = np.setdiff1d(np.arange(len(df_clean)), np.concatenate([test_idx, val_idx]))

    df_train = df_clean.iloc[train_idx].reset_index(drop=True)
    df_val = df_clean.iloc[val_idx].reset_index(drop=True)
    df_test = df_clean.iloc[test_idx].reset_index(drop=True)

    # Verify zero group overlap AND zero hash overlap
    assert len(set(df_train["_group"]) & set(df_test["_group"])) == 0
    assert len(set(df_train["_group"]) & set(df_val["_group"])) == 0
    assert len(set(df_val["_group"]) & set(df_test["_group"])) == 0
    assert len(set(df_train["_hash"]) & set(df_test["_hash"])) == 0

    audit = {
        "explicit_session_columns_in_csv": session_cols_present,
        "grouping_strategy": f"Contiguous capture-burst groups of {BURST_GROUP_SIZE} flows per (capture_day, Label) via StratifiedGroupKFold",
        "conflicting_hashes_excluded": len(conflicting),
        "duplicates_removed": dup_removed,
        "split_sizes": {"train": len(df_train), "val": len(df_val), "test": len(df_test)},
        "group_counts": {
            "train": int(df_train["_group"].nunique()),
            "val": int(df_val["_group"].nunique()),
            "test": int(df_test["_group"].nunique()),
        },
        "zero_group_overlap_verified": True,
        "zero_hash_overlap_verified": True,
    }
    return df_train, df_val, df_test, audit


def _calibration_metrics(y_true: np.ndarray, probs: np.ndarray, n_classes: int, n_bins: int = 10) -> dict[str, Any]:
    """Compute Log Loss, multi-class Brier score, ECE, and confidence diagnostics."""
    y_pred = np.argmax(probs, axis=1)
    conf = np.max(probs, axis=1)
    correct = (y_pred == y_true).astype(np.float64)

    ll = float(log_loss(y_true, probs, labels=list(range(n_classes))))

    one_hot = np.zeros((len(y_true), n_classes), dtype=np.float64)
    one_hot[np.arange(len(y_true)), y_true] = 1.0
    brier = float(np.mean(np.sum((probs - one_hot) ** 2, axis=1)))

    # Expected Calibration Error (ECE) on top-1 predicted probability
    bin_edges = np.linspace(0.0, 1.0, n_bins + 1)
    ece = 0.0
    n = len(y_true)
    for i in range(n_bins):
        lo, hi = bin_edges[i], bin_edges[i + 1]
        mask = (conf >= lo) & (conf <= hi if i == n_bins - 1 else conf < hi)
        if np.any(mask):
            bin_acc = float(np.mean(correct[mask]))
            bin_conf = float(np.mean(conf[mask]))
            ece += (float(np.sum(mask)) / n) * abs(bin_acc - bin_conf)

    high_conf_mask = conf >= 0.90
    high_conf_err = (
        float(np.mean(correct[high_conf_mask] == 0.0))
        if np.any(high_conf_mask)
        else 0.0
    )

    return {
        "log_loss": round(ll, 4),
        "multiclass_brier_score": round(brier, 4),
        "ece_10_bins": round(ece, 4),
        "mean_confidence_correct": round(float(np.mean(conf[correct == 1.0])) if np.any(correct == 1.0) else 0.0, 4),
        "mean_confidence_incorrect": round(float(np.mean(conf[correct == 0.0])) if np.any(correct == 0.0) else 0.0, 4),
        "high_conf_ge90_error_rate": round(high_conf_err, 4),
    }


def _evaluate_bundle_on_test(
    name: str,
    model: Any,
    X_test_proc: np.ndarray,
    y_test: np.ndarray,
    class_names: list[str],
    benign_idx: int,
) -> dict[str, Any]:
    probs = model.predict_proba(X_test_proc)
    y_pred = np.argmax(probs, axis=1)
    prec, rec, f1, sup = precision_recall_fscore_support(
        y_test, y_pred, labels=list(range(len(class_names))), zero_division=0
    )
    benign_mask = y_test == benign_idx
    benign_fpr = float(np.mean(y_pred[benign_mask] != benign_idx)) if np.any(benign_mask) else 0.0
    cm = confusion_matrix(y_test, y_pred, labels=list(range(len(class_names))))
    cal = _calibration_metrics(y_test, probs, len(class_names))

    return {
        "name": name,
        "accuracy": round(float(accuracy_score(y_test, y_pred)), 4),
        "macro_f1": round(float(f1_score(y_test, y_pred, average="macro", zero_division=0)), 4),
        "weighted_f1": round(float(f1_score(y_test, y_pred, average="weighted", zero_division=0)), 4),
        "benign_fpr": round(benign_fpr, 4),
        "calibration": cal,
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


def run_robustness_eval() -> dict[str, Any]:
    active_sha = assert_production_model_intact()
    equal_scale_meta = json.loads(EQUAL_SCALE_RESULTS.read_text(encoding="utf-8"))["metadata"]

    act_bundle = joblib.load(ACTIVE_MODEL_PATH)
    eq_reg_bundle = joblib.load(EQUAL_SCALE_REG_D6_W)

    feature_columns: list[str] = list(act_bundle["feature_columns"])
    class_names: list[str] = [str(c) for c in act_bundle["label_encoder"].classes_]
    benign_idx = class_names.index("BENIGN")

    df_train, df_val, df_test, audit = _load_session_grouped_splits(feature_columns)
    y_train = act_bundle["label_encoder"].transform(df_train["Label"])
    y_val = act_bundle["label_encoder"].transform(df_val["Label"])
    y_test = act_bundle["label_encoder"].transform(df_test["Label"])

    X_test_raw = df_test[feature_columns].to_numpy(dtype=np.float32)

    # 1. Evaluate existing active_model & existing equal-scale reg_d6_weighted on identical session-grouped test set
    X_test_act = act_bundle["scaler"].transform(act_bundle["imputer"].transform(X_test_raw))
    X_test_eq = eq_reg_bundle["scaler"].transform(eq_reg_bundle["imputer"].transform(X_test_raw))

    eval_active = _evaluate_bundle_on_test(
        "active_model", act_bundle["model"], X_test_act, y_test, class_names, benign_idx
    )
    eval_eq_reg = _evaluate_bundle_on_test(
        "reg_d6_weighted_from_equal_scale", eq_reg_bundle["model"], X_test_eq, y_test, class_names, benign_idx
    )

    # 2. Strictly session-grouped preprocessing & weight sensitivity sweep (1x, 2x, 3x, 5x)
    imp = SimpleImputer(strategy="median")
    scl = StandardScaler()
    X_train_grp = scl.fit_transform(imp.fit_transform(df_train[feature_columns].to_numpy(dtype=np.float32)))
    X_val_grp = scl.transform(imp.transform(df_val[feature_columns].to_numpy(dtype=np.float32)))
    X_test_grp = scl.transform(imp.transform(X_test_raw))

    minority_indices = [class_names.index(c) for c in MINORITY_CLASSES]
    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    sweep_results: list[dict[str, Any]] = []

    for w in WEIGHT_SWEEP:
        t0 = time.perf_counter()
        sw = np.where(np.isin(y_train, minority_indices), w, 1.0).astype(np.float32)
        clf = XGBClassifier(
            n_estimators=200,
            max_depth=6,
            min_child_weight=3,
            subsample=0.8,
            colsample_bytree=0.8,
            reg_lambda=1.0,
            reg_alpha=0.1,
            learning_rate=0.1,
            objective="multi:softprob",
            eval_metric="mlogloss",
            early_stopping_rounds=15,
            tree_method="hist",
            n_jobs=4,
            random_state=SEED,
        )
        clf.fit(X_train_grp, y_train, sample_weight=sw, eval_set=[(X_val_grp, y_val)], verbose=False)
        elapsed = round(time.perf_counter() - t0, 2)

        tag = f"reg_d6_grouped_w{int(w)}x"
        res_w = _evaluate_bundle_on_test(tag, clf, X_test_grp, y_test, class_names, benign_idx)
        res_w["weight"] = w
        res_w["best_iteration"] = int(getattr(clf, "best_iteration", 200))
        res_w["train_time_s"] = elapsed

        model_path = MODELS_DIR / f"{tag}.joblib"
        joblib.dump(
            {
                "model": clf,
                "imputer": imp,
                "scaler": scl,
                "label_encoder": act_bundle["label_encoder"],
                "feature_columns": feature_columns,
                "weight": w,
            },
            model_path,
            compress=3,
        )
        res_w["model_path"] = str(model_path)
        sweep_results.append(res_w)

    assert_production_model_intact()

    results = {
        "metadata": {
            "experiment": "Independent Session-Grouped Robustness & Calibration Evaluation",
            "seed": SEED,
            "active_model_sha256": active_sha,
            "equal_scale_reference_experiment": equal_scale_meta["experiment"],
            "production_model_modified": False,
            "class_names": class_names,
            "focus_classes": list(FOCUS_CLASSES),
            "minority_weighted_classes": list(MINORITY_CLASSES),
        },
        "session_grouped_audit": audit,
        "identical_test_comparison": {
            "active_model": eval_active,
            "reg_d6_weighted_from_equal_scale": eval_eq_reg,
        },
        "weight_sensitivity_sweep": sweep_results,
    }

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    RESULTS_PATH.write_text(json.dumps(results, indent=2), encoding="utf-8")
    _write_report(results)
    return results


def _write_report(res: dict[str, Any]) -> None:
    a = res["session_grouped_audit"]
    act = res["identical_test_comparison"]["active_model"]
    eq = res["identical_test_comparison"]["reg_d6_weighted_from_equal_scale"]
    sweep = res["weight_sensitivity_sweep"]

    lines = [
        "# Independent Robustness & Calibration Evaluation Report",
        "",
        f"- **Random Seed:** `{res['metadata']['seed']}`",
        f"- **Production Model (`active_model.joblib`) SHA-256:** `{res['metadata']['active_model_sha256']}` (**unchanged, all experimental models inactive**)",
        f"- **Session Grouping Strategy:** {a['grouping_strategy']}",
        f"- **Explicit Session Columns in `MachineLearningCVE`:** `{a['explicit_session_columns_in_csv']}` (none present; contiguous capture-burst grouping used instead)",
        f"- **Split Sizes (Zero Group & Hash Overlap):** Train = `{a['split_sizes']['train']:,}` ({a['group_counts']['train']} groups) | Val = `{a['split_sizes']['val']:,}` ({a['group_counts']['val']} groups) | Test = `{a['split_sizes']['test']:,}` ({a['group_counts']['test']} groups)",
        "",
        "## 1. Identical Session-Grouped Test Comparison & Calibration",
        "| Model | Acc | Macro F1 | Weighted F1 | BENIGN FPR | Log Loss | Brier Score | ECE (10-bin) | High-Conf (>=0.90) Err |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for m in [act, eq] + sweep:
        c = m["calibration"]
        lines.append(
            f"| {m['name']} | {m['accuracy']:.4f} | {m['macro_f1']:.4f} | {m['weighted_f1']:.4f} | "
            f"{m['benign_fpr']:.4f} | {c['log_loss']:.4f} | {c['multiclass_brier_score']:.4f} | "
            f"{c['ece_10_bins']:.4f} | {c['high_conf_ge90_error_rate']:.4f} |"
        )

    lines.extend([
        "",
        "## 2. Focus Minority Classes (Heartbleed, Sql Injection, XSS, Bot)",
        "| Model | Heartbleed (P / R / F1 / n) | Sql Injection (P / R / F1 / n) | XSS (P / R / F1 / n) | Bot (P / R / F1 / n) |",
        "| --- | --- | --- | --- | --- |",
    ])
    for m in [act, eq] + sweep:
        pc = m["per_class"]
        cols = []
        for cls in FOCUS_CLASSES:
            v = pc[cls]
            cols.append(f"{v['precision']:.3f} / {v['recall']:.3f} / {v['f1']:.3f} ({v['support']})")
        lines.append(f"| {m['name']} | " + " | ".join(cols) + " |")

    lines.extend([
        "",
        "## 3. Limitations & Possible Data Leakage",
        "- **`MachineLearningCVE` Lacks Explicit Session IDs:** `Flow ID`, `Source IP`, `Destination IP`, and `Timestamp` are absent in `MachineLearningCVE`; contiguous 250-flow burst grouping mitigates adjacent-flow leakage within a capture day, but cannot guarantee separation of multi-burst attacks from the same source IP.",
        "- **`active_model` & `reg_d6_weighted_from_equal_scale` Overlap Risk:** When evaluated on the independent session-grouped test set, those two previously trained artifacts may have seen flows from the same capture day during their earlier random/stratified training; the `reg_d6_grouped_w*x` sweep models are trained strictly on the disjoint session-grouped training split.",
        "- **Rare Class Variance:** `Heartbleed` and `Web Attack - Sql Injection` have single-digit test support, making recall sensitive to which burst group lands in test.",
    ])
    REPORT_PATH.write_text("\n".join(lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    out = run_robustness_eval()
    print(f"Robustness evaluation complete. Results -> {RESULTS_PATH}")
