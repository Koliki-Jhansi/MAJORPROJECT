"""Phase 5.3 — Leave-One-Capture-Day-Out (LODO) Generalization Study.

Strictly non-destructive:
- Never modifies or overwrites active_model.joblib.
- Never modifies original datasets, previous Phase 5/5.1/5.2 results, or PostgreSQL.
- Fits imputer, scaler, label encoder, and XGBoost exclusively on training days.
- Evaluates in memory-safe chunks over 100% of rows in each held-out capture day.
"""

from __future__ import annotations

import gc
import hashlib
import json
import os
from pathlib import Path
import platform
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
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.preprocessing import LabelEncoder, StandardScaler
from xgboost import XGBClassifier

PHASE53_DIR = Path(__file__).resolve().parent
PLOTS_DIR = PHASE53_DIR / "plots"
PROJECT_ROOT = PHASE53_DIR.parents[2]
BACKEND_DIR = PROJECT_ROOT / "backend"

if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from ml.preprocessing import (  # noqa: E402
    NON_FEATURE_COLUMNS,
    REDUNDANT_FEATURE_COLUMNS,
    load_csv_datasets_stratified,
)

CAPTURE_DAYS: dict[str, list[str]] = {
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

ALL_15_CLASSES = [
    "BENIGN",
    "Bot",
    "DDoS",
    "DoS GoldenEye",
    "DoS Hulk",
    "DoS Slowhttptest",
    "DoS slowloris",
    "FTP-Patator",
    "Heartbleed",
    "Infiltration",
    "PortScan",
    "SSH-Patator",
    "Web Attack - Brute Force",
    "Web Attack - Sql Injection",
    "Web Attack - XSS",
]


def _normalize_label(val: Any) -> str:
    s = "" if pd.isna(val) else str(val).strip()
    return s.replace("\ufffd", "-").replace("–", "-")


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest().upper()


def _extract_feature_columns(sample_csv: Path) -> list[str]:
    cols = [c.strip() for c in pd.read_csv(sample_csv, nrows=0).columns]
    return [
        c
        for c in cols
        if c != "Label"
        and c.lower() not in NON_FEATURE_COLUMNS
        and c.lower() not in REDUNDANT_FEATURE_COLUMNS
    ]


def run_lodo_fold(
    held_out_day: str,
    raw_dir: Path,
    feature_columns: list[str],
    train_sample_rows: int = 200000,
    random_state: int = 42,
) -> dict[str, Any]:
    """Train exclusively on 4 days (stratified 200k sample) and test on 100% of held_out_day."""
    train_files = [
        raw_dir / fname
        for day_name, fnames in CAPTURE_DAYS.items()
        if day_name != held_out_day
        for fname in fnames
    ]
    test_files = [raw_dir / fname for fname in CAPTURE_DAYS[held_out_day]]

    # 1. Load stratified 200k training sample strictly from training days
    t_train_start = time.perf_counter()
    train_df, sampling_info = load_csv_datasets_stratified(
        train_files,
        target_column="Label",
        max_rows=train_sample_rows,
        chunk_size=50000,
        random_state=random_state,
    )
    train_df.columns = [c.strip() for c in train_df.columns]
    train_df["Label"] = train_df["Label"].map(_normalize_label)
    train_df = train_df[train_df["Label"].isin(ALL_15_CLASSES)].copy()

    X_train_raw = train_df[feature_columns].replace([np.inf, -np.inf], np.nan)
    y_train_str = train_df["Label"].to_numpy()
    del train_df
    gc.collect()

    # Fit preprocessing & LabelEncoder exclusively on training days
    imputer = SimpleImputer(strategy="median")
    X_train_imp = imputer.fit_transform(X_train_raw).astype(np.float32, copy=False)
    del X_train_raw
    gc.collect()

    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train_imp).astype(np.float32, copy=False)
    del X_train_imp
    gc.collect()

    label_encoder = LabelEncoder()
    y_train = label_encoder.fit_transform(y_train_str)
    train_classes = list(label_encoder.classes_)

    model = XGBClassifier(
        n_estimators=200,
        max_depth=6,
        learning_rate=0.1,
        subsample=0.8,
        colsample_bytree=0.8,
        random_state=random_state,
        n_jobs=2,
        eval_metric="mlogloss",
        tree_method="hist",
    )
    model.fit(X_train_scaled, y_train)
    train_time_s = round(time.perf_counter() - t_train_start, 2)

    train_class_counts = {
        str(k): int(v) for k, v in pd.Series(y_train_str).value_counts().items()
    }
    del X_train_scaled, y_train, y_train_str
    gc.collect()

    # 2. Evaluate in memory-safe chunks over 100% of held-out day rows
    y_true_all: list[str] = []
    y_pred_all: list[str] = []
    t_inf_total = 0.0

    for tf in test_files:
        raw_cols = list(pd.read_csv(tf, nrows=0).columns)
        clean_to_raw = {c.strip(): c for c in raw_cols}
        use_cols = [clean_to_raw[c] for c in feature_columns] + [clean_to_raw["Label"]]

        for chunk in pd.read_csv(tf, usecols=use_cols, chunksize=100000):
            chunk.columns = [c.strip() for c in chunk.columns]
            labels = chunk["Label"].map(_normalize_label)
            valid_mask = labels.isin(ALL_15_CLASSES)
            if not valid_mask.any():
                continue

            X_chunk = chunk.loc[valid_mask, feature_columns].replace([np.inf, -np.inf], np.nan)
            X_imp = imputer.transform(X_chunk).astype(np.float32, copy=False)
            X_scaled = scaler.transform(X_imp).astype(np.float32, copy=False)

            t0 = time.perf_counter()
            pred_ids = model.predict(X_scaled)
            t_inf_total += time.perf_counter() - t0

            pred_labels = label_encoder.inverse_transform(pred_ids).tolist()
            y_true_all.extend(labels.loc[valid_mask].tolist())
            y_pred_all.extend(pred_labels)

    y_true_arr = np.array(y_true_all)
    y_pred_arr = np.array(y_pred_all)

    test_classes_present = sorted(set(y_true_all))
    eval_labels = sorted(set(y_true_all) | set(y_pred_all))
    classes_absent_from_train = sorted(set(ALL_15_CLASSES) - set(train_classes))
    classes_absent_from_test = sorted(set(ALL_15_CLASSES) - set(test_classes_present))

    acc = float(accuracy_score(y_true_arr, y_pred_arr))
    f1_w = float(f1_score(y_true_arr, y_pred_arr, average="weighted", zero_division=0))
    f1_m_present = float(f1_score(y_true_arr, y_pred_arr, labels=test_classes_present, average="macro", zero_division=0))
    prec_m_present = float(precision_score(y_true_arr, y_pred_arr, labels=test_classes_present, average="macro", zero_division=0))
    rec_m_present = float(recall_score(y_true_arr, y_pred_arr, labels=test_classes_present, average="macro", zero_division=0))

    benign_mask = y_true_arr == "BENIGN"
    benign_total = int(benign_mask.sum())
    benign_fp = int((y_pred_arr[benign_mask] != "BENIGN").sum()) if benign_total > 0 else 0
    benign_fpr = float(benign_fp / benign_total) if benign_total > 0 else 0.0

    # Binary malicious-detection rate on held-out attack rows (predicts ANY non-BENIGN class)
    attack_mask = y_true_arr != "BENIGN"
    attack_total = int(attack_mask.sum())
    attack_detected_as_malicious = int((y_pred_arr[attack_mask] != "BENIGN").sum()) if attack_total > 0 else 0
    binary_attack_recall = (
        float(attack_detected_as_malicious / attack_total) if attack_total > 0 else None
    )

    cls_rep = classification_report(
        y_true_arr,
        y_pred_arr,
        labels=eval_labels,
        target_names=eval_labels,
        output_dict=True,
        zero_division=0,
    )
    cm = confusion_matrix(y_true_arr, y_pred_arr, labels=eval_labels)

    return {
        "held_out_day": held_out_day,
        "test_files": [f.name for f in test_files],
        "train_sampled_rows": int(sum(train_class_counts.values())),
        "test_total_rows": int(len(y_true_all)),
        "train_time_s": train_time_s,
        "inference_time_ms": round(t_inf_total * 1000.0, 2),
        "train_classes": train_classes,
        "train_class_counts": train_class_counts,
        "test_classes_present": test_classes_present,
        "classes_absent_from_train": classes_absent_from_train,
        "classes_absent_from_test": classes_absent_from_test,
        "metrics": {
            "accuracy": round(acc, 6),
            "f1_weighted": round(f1_w, 6),
            "f1_macro_test_present_classes": round(f1_m_present, 6),
            "precision_macro_test_present_classes": round(prec_m_present, 6),
            "recall_macro_test_present_classes": round(rec_m_present, 6),
            "benign_total": benign_total,
            "benign_false_positives": benign_fp,
            "benign_fpr": round(benign_fpr, 6),
            "attack_total": attack_total,
            "attack_detected_as_any_malicious": attack_detected_as_malicious,
            "binary_unseen_attack_recall": round(binary_attack_recall, 6) if binary_attack_recall is not None else None,
        },
        "eval_matrix_labels": eval_labels,
        "per_class": {
            lbl: {
                "precision": round(float(cls_rep[lbl]["precision"]), 4),
                "recall": round(float(cls_rep[lbl]["recall"]), 4),
                "f1": round(float(cls_rep[lbl]["f1-score"]), 4),
                "support": int(cls_rep[lbl]["support"]),
            }
            for lbl in eval_labels
        },
        "confusion_matrix": cm.tolist(),
    }


def _write_lodo_summary_svg(path: Path, folds: list[dict[str, Any]]) -> None:
    width, bar_h, gap, top_pad, left_pad, right_pad = 840, 28, 14, 54, 210, 210
    height = top_pad + len(folds) * (bar_h + gap) + 28
    chart_w = width - left_pad - right_pad

    lines = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
        '<rect width="100%" height="100%" fill="#0f172a" rx="8"/>',
        '<text x="24" y="34" fill="#f8fafc" font-family="Segoe UI, Arial, sans-serif" font-size="15" font-weight="600">Phase 5.3: Leave-One-Capture-Day-Out Benign FPR &amp; Unseen Attack Recall</text>',
    ]
    for i, f in enumerate(folds):
        y = top_pad + i * (bar_h + gap)
        m = f["metrics"]
        rec = m["binary_unseen_attack_recall"]
        rec_pct = round(rec * 100.0, 2) if rec is not None else 0.0
        w = max(2.0, (rec_pct / 100.0) * chart_w)
        lbl = f"Hold out {f['held_out_day']}"
        rec_str = f"{rec_pct:.2f}% binary attack recall" if rec is not None else "BENIGN-only day (N/A)"
        lines.append(f'<text x="24" y="{y + 19}" fill="#cbd5e1" font-family="Segoe UI, Arial, sans-serif" font-size="12">{lbl}</text>')
        lines.append(f'<rect x="{left_pad}" y="{y}" width="{w:.1f}" height="{bar_h}" fill="#f59e0b" rx="4"/>')
        lines.append(f'<text x="{left_pad + w + 8:.1f}" y="{y + 19}" fill="#f1f5f9" font-family="Consolas, monospace" font-size="11">{rec_str} | FPR={m["benign_fpr"]:.5f}</text>')
    lines.append("</svg>")
    path.write_text("\n".join(lines), encoding="utf-8")


def main() -> None:
    PLOTS_DIR.mkdir(parents=True, exist_ok=True)
    raw_dir = BACKEND_DIR / "dataset" / "MachineLearningCVE"
    sample_csv = raw_dir / "Monday-WorkingHours.pcap_ISCX.csv"
    feature_columns = _extract_feature_columns(sample_csv)

    day_hashes = {
        fname: _sha256_file(raw_dir / fname)
        for fnames in CAPTURE_DAYS.values()
        for fname in fnames
    }

    folds = []
    for day_name in ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday"]:
        print(f"=== Running LODO Fold: Held-Out {day_name} ===")
        fold_res = run_lodo_fold(day_name, raw_dir, feature_columns)
        folds.append(fold_res)
        print(
            f"  {day_name}: acc={fold_res['metrics']['accuracy']} "
            f"fpr={fold_res['metrics']['benign_fpr']} "
            f"binary_attack_recall={fold_res['metrics']['binary_unseen_attack_recall']}"
        )

    out = {
        "environment": {
            "python_version": platform.python_version(),
            "os": platform.platform(),
            "cpu_cores": os.cpu_count(),
            "random_seed": 42,
            "train_sample_rows_per_fold": 200000,
        },
        "feature_count": len(feature_columns),
        "feature_columns": feature_columns,
        "dataset_sha256": day_hashes,
        "folds": folds,
    }
    (PHASE53_DIR / "phase5_3_results.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    _write_lodo_summary_svg(PLOTS_DIR / "phase5_3_lodo_summary.svg", folds)
    print("DONE! Saved phase5_3_results.json")


if __name__ == "__main__":
    main()
