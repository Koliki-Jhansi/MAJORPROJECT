"""Evaluation metrics, grouped category evaluation, and leak-free cross-validation."""

import gc
from typing import Any, Callable

import numpy as np
import pandas as pd
from sklearn.impute import SimpleImputer
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import StratifiedKFold
from sklearn.preprocessing import LabelEncoder, StandardScaler

from ml.preprocessing import BENIGN_LABELS, map_attack_category

GROUPED_ATTACK_MAPPING: dict[str, str] = {
    "BENIGN": "Normal",
    "Normal": "Normal",
    "DDoS": "DDoS",
    "DoS Hulk": "DoS",
    "DoS GoldenEye": "DoS",
    "DoS slowloris": "DoS",
    "DoS Slowhttptest": "DoS",
    "PortScan": "Port Scanning",
    "FTP-Patator": "Brute Force",
    "SSH-Patator": "Brute Force",
    "Web Attack - Brute Force": "Web Attack",
    "Web Attack - XSS": "Web Attack",
    "Web Attack - Sql Injection": "Web Attack",
    "Bot": "Botnet",
    "Infiltration": "Infiltration",
    "Heartbleed": "Heartbleed",
}


def map_to_grouped_category(label: str, custom_mapping: dict[str, str] | None = None) -> str:
    """Map fine-grained labels into grouped attack categories (explicitly collapsing Web Attacks)."""
    cleaned = str(label).strip()
    if custom_mapping and cleaned in custom_mapping:
        return custom_mapping[cleaned]
    if cleaned in GROUPED_ATTACK_MAPPING:
        return GROUPED_ATTACK_MAPPING[cleaned]
    return map_attack_category(cleaned)


def evaluate_predictions(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    class_labels: list[str],
) -> dict[str, Any]:
    """Compute Accuracy, Precision, Recall, macro/weighted F1, Confusion Matrix, and FPR."""
    label_indices = list(range(len(class_labels)))

    accuracy = float(accuracy_score(y_true, y_pred))
    precision = float(
        precision_score(y_true, y_pred, labels=label_indices, average="weighted", zero_division=0)
    )
    recall = float(
        recall_score(y_true, y_pred, labels=label_indices, average="weighted", zero_division=0)
    )
    f1_weighted = float(
        f1_score(y_true, y_pred, labels=label_indices, average="weighted", zero_division=0)
    )
    f1_macro = float(
        f1_score(y_true, y_pred, labels=label_indices, average="macro", zero_division=0)
    )
    cm = confusion_matrix(y_true, y_pred, labels=label_indices).tolist()

    benign_indices = {
        idx for idx, lbl in enumerate(class_labels) if str(lbl).strip().lower() in BENIGN_LABELS
    }
    if benign_indices:
        y_true_attack = np.array([0 if int(val) in benign_indices else 1 for val in y_true])
        y_pred_attack = np.array([0 if int(val) in benign_indices else 1 for val in y_pred])
        fp = int(np.sum((y_true_attack == 0) & (y_pred_attack == 1)))
        tn = int(np.sum((y_true_attack == 0) & (y_pred_attack == 0)))
        fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    else:
        cm_arr = np.array(cm)
        fp_per_class = cm_arr.sum(axis=0) - np.diag(cm_arr)
        tn_per_class = cm_arr.sum() - (
            cm_arr.sum(axis=1) + cm_arr.sum(axis=0) - np.diag(cm_arr)
        )
        denom = fp_per_class + tn_per_class
        rates = np.where(denom > 0, fp_per_class / np.maximum(denom, 1), 0.0)
        fpr = float(np.mean(rates)) if len(rates) else 0.0

    per_class = classification_report(
        y_true,
        y_pred,
        labels=label_indices,
        target_names=class_labels,
        output_dict=True,
        zero_division=0,
    )
    zero_support_classes = [
        lbl for lbl in class_labels if int(per_class[lbl]["support"]) == 0
    ]

    return {
        "accuracy": round(accuracy, 6),
        "precision": round(precision, 6),
        "recall": round(recall, 6),
        "f1_score": round(f1_weighted, 6),
        "weighted_f1": round(f1_weighted, 6),
        "macro_f1": round(f1_macro, 6),
        "false_positive_rate": round(fpr, 6),
        "confusion_matrix": cm,
        "class_labels": class_labels,
        "zero_support_classes": zero_support_classes,
        "per_class_report": per_class,
        "test_samples": int(len(y_true)),
    }


def evaluate_grouped_predictions(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    class_labels: list[str],
    custom_mapping: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Project fine-grained predictions into grouped attack categories and compute full metrics."""
    class_mapping = {
        lbl: map_to_grouped_category(lbl, custom_mapping=custom_mapping)
        for lbl in class_labels
    }
    grouped_labels = sorted(set(class_mapping.values()))
    grouped_to_idx = {lbl: idx for idx, lbl in enumerate(grouped_labels)}

    y_true_grouped = np.array([grouped_to_idx[class_mapping[class_labels[int(i)]]] for i in y_true])
    y_pred_grouped = np.array([grouped_to_idx[class_mapping[class_labels[int(i)]]] for i in y_pred])

    metrics = evaluate_predictions(y_true_grouped, y_pred_grouped, grouped_labels)
    metrics["class_mapping"] = class_mapping
    return metrics


def run_stratified_cross_validation(
    df: pd.DataFrame,
    feature_columns: list[str],
    target_column: str,
    classifier_factory: Callable[[int], Any],
    n_splits: int = 5,
    random_state: int = 42,
) -> dict[str, Any]:
    """Run stratified k-fold CV with imputer, scaler, and encoder fit strictly per training fold."""
    y_series = df[target_column].fillna("").astype(str).str.strip()
    valid_mask = y_series != ""
    X_raw = df.loc[valid_mask, feature_columns].copy()
    y_raw = y_series.loc[valid_mask].to_numpy()

    X_raw.replace([np.inf, -np.inf], np.nan, inplace=True)
    for col in X_raw.columns:
        if not pd.api.types.is_numeric_dtype(X_raw[col]):
            converted = pd.to_numeric(X_raw[col], errors="coerce")
            if converted.notna().sum() >= max(1, int(0.5 * len(X_raw))):
                X_raw[col] = converted.astype(np.float64)
            else:
                X_raw[col] = (
                    X_raw[col].astype("category").cat.codes.replace(-1, np.nan).astype(np.float64)
                )

    # Deduplicate only genuine full-row duplicates in original source precision before CV splitting.
    X_raw["_tmp_cv_target_"] = y_raw
    X_raw = X_raw.drop_duplicates().reset_index(drop=True)
    y_raw = X_raw.pop("_tmp_cv_target_").to_numpy()

    class_counts = {str(k): int(v) for k, v in pd.Series(y_raw).value_counts().to_dict().items()}
    min_count = min(class_counts.values()) if class_counts else 0
    if len(class_counts) < 2 or min_count < 2:
        return {
            "executed": False,
            "n_splits": 0,
            "warnings": [
                "Cross-validation skipped: every class needs at least 2 records."
            ],
            "insufficient_classes": class_counts,
        }

    insufficient_classes = {
        cls: cnt for cls, cnt in sorted(class_counts.items()) if cnt < n_splits
    }
    warnings_list: list[str] = []
    if insufficient_classes:
        warnings_list.append(
            f"Classes with fewer than {n_splits} records cannot appear in every validation fold "
            f"and have high evaluation variance: {insufficient_classes}"
        )

    all_labels = sorted(class_counts.keys())
    skf = StratifiedKFold(n_splits=n_splits, shuffle=True, random_state=random_state)

    fold_metrics: list[dict[str, float]] = []
    per_class_fold_support: dict[str, list[int]] = {lbl: [] for lbl in all_labels}

    for fold_idx, (train_idx, val_idx) in enumerate(skf.split(X_raw, y_raw), start=1):
        X_tr_df = X_raw.iloc[train_idx]
        X_val_df = X_raw.iloc[val_idx]
        y_tr_raw = y_raw[train_idx]
        y_val_raw = y_raw[val_idx]

        # Fit preprocessing strictly inside each training fold to prevent data leakage.
        fold_imputer = SimpleImputer(strategy="median")
        X_tr_imp = fold_imputer.fit_transform(X_tr_df).astype(np.float32, copy=False)
        X_val_imp = fold_imputer.transform(X_val_df).astype(np.float32, copy=False)

        fold_scaler = StandardScaler()
        X_tr_scaled = fold_scaler.fit_transform(X_tr_imp).astype(np.float32, copy=False)
        X_val_scaled = fold_scaler.transform(X_val_imp).astype(np.float32, copy=False)

        fold_encoder = LabelEncoder()
        fold_encoder.fit(all_labels)
        y_tr = fold_encoder.transform(y_tr_raw)
        y_val = fold_encoder.transform(y_val_raw)

        clf = classifier_factory(len(all_labels))
        clf.fit(X_tr_scaled, y_tr)
        y_val_pred = clf.predict(X_val_scaled)

        eval_res = evaluate_predictions(y_val, y_val_pred, all_labels)
        fold_metrics.append(
            {
                "fold": fold_idx,
                "accuracy": eval_res["accuracy"],
                "macro_f1": eval_res["macro_f1"],
                "weighted_f1": eval_res["weighted_f1"],
                "precision": eval_res["precision"],
                "recall": eval_res["recall"],
                "false_positive_rate": eval_res["false_positive_rate"],
            }
        )
        for lbl in all_labels:
            per_class_fold_support[lbl].append(int(eval_res["per_class_report"][lbl]["support"]))

        del X_tr_imp, X_val_imp, X_tr_scaled, X_val_scaled, clf
        gc.collect()

    summary: dict[str, dict[str, float]] = {}
    for metric_key in ("accuracy", "macro_f1", "weighted_f1", "precision", "recall", "false_positive_rate"):
        vals = [m[metric_key] for m in fold_metrics]
        summary[metric_key] = {
            "mean": round(float(np.mean(vals)), 6),
            "std": round(float(np.std(vals, ddof=0)), 6),
        }

    return {
        "executed": True,
        "n_splits": n_splits,
        "leakage_free_per_fold_preprocessing": True,
        "summary": summary,
        "folds": fold_metrics,
        "per_class_support_across_folds": per_class_fold_support,
        "insufficient_classes": insufficient_classes,
        "warnings": warnings_list,
    }
