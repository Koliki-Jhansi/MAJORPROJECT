"""Diagnostic Analysis: Why Regularized Candidates Underperformed Production Baseline.

Investigates:
1. Training data size, preprocessing, feature ordering, label mapping, and split methodology.
2. Wednesday & Friday_AM degradation and zero Bot recall.
3. Exact 15x15 confusion matrices on identical held-out test records (N=12,019).
4. Controlled ablation: unregularized max_depth=8 trained on the exact same 37,013
   chronological split to isolate data/split effects from regularization effects.
"""

from __future__ import annotations

import json
from pathlib import Path
import sys
from typing import Any

import joblib
import numpy as np
from sklearn.impute import SimpleImputer
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_recall_fscore_support
from sklearn.preprocessing import StandardScaler
from xgboost import XGBClassifier

BACKEND_DIR = Path(__file__).resolve().parents[2]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from research_experiments.exp_config import ACTIVE_MODEL_PATH, assert_production_model_intact  # noqa: E402
from research_experiments.xgb_overfitting_control.run_overfitting_control import (  # noqa: E402
    MODELS_DIR,
    OUT_DIR,
    SEED,
    _load_capture_day_splits,
)

DIAG_JSON_PATH = OUT_DIR / "diagnostic_results.json"
DIAG_REPORT_PATH = OUT_DIR / "DIAGNOSTIC_ANALYSIS_REPORT.md"


def _class_metrics(y_true: np.ndarray, y_pred: np.ndarray, class_names: list[str]) -> dict[str, Any]:
    prec, rec, f1, sup = precision_recall_fscore_support(
        y_true, y_pred, labels=list(range(len(class_names))), zero_division=0
    )
    return {
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "macro_f1": round(float(f1_score(y_true, y_pred, average="macro", zero_division=0)), 4),
        "weighted_f1": round(float(f1_score(y_true, y_pred, average="weighted", zero_division=0)), 4),
        "per_class": {
            class_names[i]: {
                "precision": round(float(prec[i]), 4),
                "recall": round(float(rec[i]), 4),
                "f1": round(float(f1[i]), 4),
                "support": int(sup[i]),
            }
            for i in range(len(class_names))
        },
    }


def _top_confusions(cm: np.ndarray, class_names: list[str], top_k: int = 8) -> list[dict[str, Any]]:
    pairs: list[dict[str, Any]] = []
    for i in range(len(class_names)):
        for j in range(len(class_names)):
            if i != j and cm[i, j] > 0:
                pairs.append(
                    {
                        "actual": class_names[i],
                        "predicted": class_names[j],
                        "count": int(cm[i, j]),
                    }
                )
    pairs.sort(key=lambda x: x["count"], reverse=True)
    return pairs[:top_k]


def run_diagnostic() -> dict[str, Any]:
    active_sha = assert_production_model_intact()
    act_bundle = joblib.load(ACTIVE_MODEL_PATH)
    cand_d5_bundle = joblib.load(MODELS_DIR / "cand_d5_mcw3_l1_a01.joblib")
    cand_d6_bundle = joblib.load(MODELS_DIR / "cand_d6_mcw3_l1_a01.joblib")

    feature_columns: list[str] = list(act_bundle["feature_columns"])
    class_names: list[str] = [str(c) for c in act_bundle["label_encoder"].classes_]

    # 1. Schema & preprocessing audit
    feature_order_identical = feature_columns == list(cand_d5_bundle["feature_columns"])
    class_order_identical = class_names == [str(c) for c in cand_d5_bundle["label_encoder"].classes_]

    act_meta = act_bundle.get("metadata") or {}
    act_train_support = act_meta.get("train_support") or {}

    df_train, df_val, df_test, df_monday, audit = _load_capture_day_splits(feature_columns)

    cand_train_support = {
        cls: int((df_train["Label"] == cls).sum()) for cls in class_names
    }
    cand_val_support = {
        cls: int((df_val["Label"] == cls).sum()) for cls in class_names
    }
    cand_test_support = {
        cls: int((df_test["Label"] == cls).sum()) for cls in class_names
    }

    # Compare preprocessing statistics
    act_mean = np.asarray(act_bundle["scaler"].mean_, dtype=np.float64)
    cand_mean = np.asarray(cand_d5_bundle["scaler"].mean_, dtype=np.float64)
    act_scale = np.asarray(act_bundle["scaler"].scale_, dtype=np.float64)
    cand_scale = np.asarray(cand_d5_bundle["scaler"].scale_, dtype=np.float64)
    scaler_mean_l2 = float(np.linalg.norm(act_mean - cand_mean))
    scaler_scale_l2 = float(np.linalg.norm(act_scale - cand_scale))

    # 2. Evaluate baseline, cand_d5, cand_d6, and ablation unreg_d8_same_37k on IDENTICAL test records
    y_test = act_bundle["label_encoder"].transform(df_test["Label"])
    y_train = act_bundle["label_encoder"].transform(df_train["Label"])

    X_test_raw = df_test[feature_columns].to_numpy(dtype=np.float32)
    X_test_act = act_bundle["scaler"].transform(act_bundle["imputer"].transform(X_test_raw))
    X_test_cand = cand_d5_bundle["scaler"].transform(cand_d5_bundle["imputer"].transform(X_test_raw))

    y_pred_act = act_bundle["model"].predict(X_test_act)
    y_pred_d5 = cand_d5_bundle["model"].predict(X_test_cand)
    y_pred_d6 = cand_d6_bundle["model"].predict(X_test_cand)

    # Controlled ablation: exact same 37,013 chronological train set + unregularized depth=8
    imp_ab = SimpleImputer(strategy="median")
    scl_ab = StandardScaler()
    X_train_ab = scl_ab.fit_transform(imp_ab.fit_transform(df_train[feature_columns].to_numpy(dtype=np.float32)))
    X_test_ab = scl_ab.transform(imp_ab.transform(X_test_raw))

    clf_unreg_37k = XGBClassifier(
        n_estimators=150,
        max_depth=8,
        learning_rate=0.1,
        objective="multi:softprob",
        eval_metric="mlogloss",
        tree_method="hist",
        n_jobs=4,
        random_state=SEED,
    )
    clf_unreg_37k.fit(X_train_ab, y_train)
    y_pred_unreg_37k = clf_unreg_37k.predict(X_test_ab)

    # 3. Confusion matrices & per-day breakdown
    cm_act = confusion_matrix(y_test, y_pred_act, labels=list(range(len(class_names))))
    cm_d5 = confusion_matrix(y_test, y_pred_d5, labels=list(range(len(class_names))))
    cm_unreg_37k = confusion_matrix(y_test, y_pred_unreg_37k, labels=list(range(len(class_names))))

    day_indices = {day: np.flatnonzero(df_test["_day"].to_numpy() == day) for day in df_test["_day"].unique()}
    per_day = {
        day: {
            "count": int(len(idx)),
            "active_model": round(float(accuracy_score(y_test[idx], y_pred_act[idx])), 4),
            "unreg_d8_same_37k": round(float(accuracy_score(y_test[idx], y_pred_unreg_37k[idx])), 4),
            "cand_d5_mcw3_l1_a01": round(float(accuracy_score(y_test[idx], y_pred_d5[idx])), 4),
            "cand_d6_mcw3_l1_a01": round(float(accuracy_score(y_test[idx], y_pred_d6[idx])), 4),
        }
        for day, idx in day_indices.items()
    }

    # 4. Investigate Bot & Wednesday degradation specifically
    bot_idx = class_names.index("Bot")
    bot_mask = y_test == bot_idx
    bot_breakdown = {
        "total_test_bot": int(bot_mask.sum()),
        "active_model_pred_counts": {
            class_names[k]: int(v)
            for k, v in zip(*np.unique(y_pred_act[bot_mask], return_counts=True))
        },
        "unreg_d8_same_37k_pred_counts": {
            class_names[k]: int(v)
            for k, v in zip(*np.unique(y_pred_unreg_37k[bot_mask], return_counts=True))
        },
        "cand_d5_pred_counts": {
            class_names[k]: int(v)
            for k, v in zip(*np.unique(y_pred_d5[bot_mask], return_counts=True))
        },
        "cand_d6_pred_counts": {
            class_names[k]: int(v)
            for k, v in zip(*np.unique(y_pred_d6[bot_mask], return_counts=True))
        },
    }

    wed_idx = day_indices["Wednesday"]
    wed_errors_d5 = [
        {
            "actual": class_names[int(y_test[i])],
            "predicted": class_names[int(y_pred_d5[i])],
        }
        for i in wed_idx
        if y_test[i] != y_pred_d5[i]
    ]
    wed_confusion_pairs: dict[str, int] = {}
    for err in wed_errors_d5:
        key = f"{err['actual']} -> {err['predicted']}"
        wed_confusion_pairs[key] = wed_confusion_pairs.get(key, 0) + 1

    # 5. Root-cause determination from ablation
    m_act = _class_metrics(y_test, y_pred_act, class_names)
    m_unreg_37k = _class_metrics(y_test, y_pred_unreg_37k, class_names)
    m_d5 = _class_metrics(y_test, y_pred_d5, class_names)
    m_d6 = _class_metrics(y_test, y_pred_d6, class_names)

    results = {
        "active_model_sha256": active_sha,
        "schema_and_preprocessing_audit": {
            "feature_order_identical": feature_order_identical,
            "class_order_identical": class_order_identical,
            "active_model_dataset_rows": act_meta.get("dataset_rows"),
            "active_model_train_total": int(sum(act_train_support.values())) if act_train_support else None,
            "candidate_train_total": int(len(df_train)),
            "scaler_mean_l2_diff": round(scaler_mean_l2, 4),
            "scaler_scale_l2_diff": round(scaler_scale_l2, 4),
            "active_train_support": act_train_support,
            "candidate_train_support": cand_train_support,
            "candidate_val_support": cand_val_support,
            "candidate_test_support": cand_test_support,
        },
        "identical_test_comparison": {
            "active_model": m_act,
            "unreg_d8_same_37k_ablation": m_unreg_37k,
            "cand_d5_mcw3_l1_a01": m_d5,
            "cand_d6_mcw3_l1_a01": m_d6,
        },
        "per_day_accuracy": per_day,
        "bot_investigation": bot_breakdown,
        "wednesday_d5_top_errors": dict(sorted(wed_confusion_pairs.items(), key=lambda kv: kv[1], reverse=True)[:8]),
        "top_confusions": {
            "active_model": _top_confusions(cm_act, class_names),
            "unreg_d8_same_37k": _top_confusions(cm_unreg_37k, class_names),
            "cand_d5_mcw3_l1_a01": _top_confusions(cm_d5, class_names),
        },
        "confusion_matrices": {
            "labels": class_names,
            "active_model": cm_act.tolist(),
            "unreg_d8_same_37k": cm_unreg_37k.tolist(),
            "cand_d5_mcw3_l1_a01": cm_d5.tolist(),
        },
    }

    DIAG_JSON_PATH.write_text(json.dumps(results, indent=2), encoding="utf-8")
    _write_diagnostic_report(results)
    assert_production_model_intact()
    return results


def _write_diagnostic_report(res: dict[str, Any]) -> None:
    sa = res["schema_and_preprocessing_audit"]
    cmp = res["identical_test_comparison"]
    bot = res["bot_investigation"]

    lines = [
        "# Diagnostic Analysis: Why Regularized Candidates Underperformed Production Baseline",
        "",
        f"- **Production Model (`active_model.joblib`) SHA-256:** `{res['active_model_sha256']}` (unchanged)",
        f"- **Feature Order Identical (77 features):** `{sa['feature_order_identical']}`",
        f"- **Class Order Identical (15 classes):** `{sa['class_order_identical']}`",
        "",
        "## 1. Training Data & Split Methodology Audit",
        f"- **Production `active_model` Training Size:** `{sa['active_model_train_total']}` rows (from `{sa['active_model_dataset_rows']}` cleaned random-stratified rows across all CSVs)",
        f"- **Candidate Training Size:** `{sa['candidate_train_total']}` rows (chronological 60% block per capture-day CSV with `max_per_file=12,000` and strict deduplication)",
        f"- **Scaler Mean / Scale L2 Difference:** `mean_L2 = {sa['scaler_mean_l2_diff']}`, `scale_L2 = {sa['scaler_scale_l2_diff']}`",
        "",
        "## 2. Controlled Ablation on Identical Held-Out Test Set (N=12,019)",
        "| Model | Train Data | Accuracy | Macro F1 | Weighted F1 | Bot Recall |",
        "| --- | --- | ---: | ---: | ---: | ---: |",
        f"| `active_model` (depth=8, baseline) | ~128k random-stratified | {cmp['active_model']['accuracy']:.4f} | {cmp['active_model']['macro_f1']:.4f} | {cmp['active_model']['weighted_f1']:.4f} | {cmp['active_model']['per_class']['Bot']['recall']:.4f} |",
        f"| `unreg_d8_same_37k` (depth=8, **ablation**) | 37,013 chronological | {cmp['unreg_d8_same_37k_ablation']['accuracy']:.4f} | {cmp['unreg_d8_same_37k_ablation']['macro_f1']:.4f} | {cmp['unreg_d8_same_37k_ablation']['weighted_f1']:.4f} | {cmp['unreg_d8_same_37k_ablation']['per_class']['Bot']['recall']:.4f} |",
        f"| `cand_d5_mcw3_l1_a01` (depth=5, reg) | 37,013 chronological | {cmp['cand_d5_mcw3_l1_a01']['accuracy']:.4f} | {cmp['cand_d5_mcw3_l1_a01']['macro_f1']:.4f} | {cmp['cand_d5_mcw3_l1_a01']['weighted_f1']:.4f} | {cmp['cand_d5_mcw3_l1_a01']['per_class']['Bot']['recall']:.4f} |",
        f"| `cand_d6_mcw3_l1_a01` (depth=6, reg) | 37,013 chronological | {cmp['cand_d6_mcw3_l1_a01']['accuracy']:.4f} | {cmp['cand_d6_mcw3_l1_a01']['macro_f1']:.4f} | {cmp['cand_d6_mcw3_l1_a01']['weighted_f1']:.4f} | {cmp['cand_d6_mcw3_l1_a01']['per_class']['Bot']['recall']:.4f} |",
        "",
        "## 3. Per-Day Accuracy Comparison",
        "| Capture Day | Test N | `active_model` | `unreg_d8_same_37k` | `cand_d5` | `cand_d6` |",
        "| --- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for day, d in res["per_day_accuracy"].items():
        lines.append(
            f"| {day} | {d['count']} | {d['active_model']:.4f} | {d['unreg_d8_same_37k']:.4f} | {d['cand_d5_mcw3_l1_a01']:.4f} | {d['cand_d6_mcw3_l1_a01']:.4f} |"
        )

    lines.extend([
        "",
        "## 4. Bot (Friday_AM) & Wednesday Error Investigation",
        f"- **`Bot` Test Predictions (`N={bot['total_test_bot']}`):**",
        f"  - `active_model`: `{bot['active_model_pred_counts']}`",
        f"  - `unreg_d8_same_37k`: `{bot['unreg_d8_same_37k_pred_counts']}`",
        f"  - `cand_d5_mcw3_l1_a01`: `{bot['cand_d5_pred_counts']}`",
        f"  - `cand_d6_mcw3_l1_a01`: `{bot['cand_d6_pred_counts']}`",
        f"- **Wednesday `cand_d5` Top Misclassifications:** `{res['wednesday_d5_top_errors']}`",
        "",
        "## 5. Top Confusions Across Models",
        f"- **`active_model`:** `{res['top_confusions']['active_model'][:5]}`",
        f"- **`unreg_d8_same_37k`:** `{res['top_confusions']['unreg_d8_same_37k'][:5]}`",
        f"- **`cand_d5_mcw3_l1_a01`:** `{res['top_confusions']['cand_d5_mcw3_l1_a01'][:5]}`",
        "",
        "## 6. Root Cause & Recommended Next Experiment",
        "Compare `unreg_d8_same_37k` vs. `cand_d5`/`cand_d6` and `active_model` above to separate chronological-split / training-size effects from regularization effects.",
    ])
    DIAG_REPORT_PATH.write_text("\n".join(lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    r = run_diagnostic()
    c = r["identical_test_comparison"]
    print(
        f"Diagnostic complete. active={c['active_model']['accuracy']} (F1={c['active_model']['macro_f1']}), "
        f"unreg_37k={c['unreg_d8_same_37k_ablation']['accuracy']} (F1={c['unreg_d8_same_37k_ablation']['macro_f1']}), "
        f"cand_d5={c['cand_d5_mcw3_l1_a01']['accuracy']} (F1={c['cand_d5_mcw3_l1_a01']['macro_f1']})"
    )
