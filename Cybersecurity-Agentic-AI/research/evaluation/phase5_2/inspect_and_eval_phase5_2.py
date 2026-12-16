"""Phase 5.2 Capture-Day Provenance & Non-Destructive Per-Day Evaluation Script.

Strictly read-only against active_model.joblib, original datasets, and PostgreSQL.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import platform
import sys
import time
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)

PHASE52_DIR = Path(__file__).resolve().parent
PLOTS_DIR = PHASE52_DIR / "plots"
PROJECT_ROOT = PHASE52_DIR.parents[2]
BACKEND_DIR = PROJECT_ROOT / "backend"

if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from ml.preprocessing import load_csv_datasets_stratified, preprocess_dataset  # noqa: E402


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest().upper()


def inspect_capture_days(raw_dir: Path) -> dict[str, Any]:
    """Inspect all 8 CICIDS2017 MachineLearningCVE CSVs for provenance, columns, and class counts."""
    files = sorted(raw_dir.glob("*.csv"))
    day_summary = []
    for f in files:
        header = [c.strip() for c in pd.read_csv(f, nrows=0).columns]
        has_ts = any("timestamp" in c.lower() for c in header)
        has_sid = any(k in c.lower() for c in header for k in ("flow id", "source ip", "src ip"))
        label_col_raw = [c for c in pd.read_csv(f, nrows=0).columns if c.strip() == "Label"][0]

        counts: dict[str, int] = {}
        total_rows = 0
        for chunk in pd.read_csv(f, usecols=[label_col_raw], chunksize=100000):
            s = chunk[label_col_raw].fillna("").astype(str).str.strip()
            total_rows += len(s)
            for k, v in s.value_counts().items():
                counts[str(k)] = counts.get(str(k), 0) + int(v)

        day_summary.append(
            {
                "filename": f.name,
                "sha256": _sha256_file(f),
                "total_rows": total_rows,
                "column_count": len(header),
                "has_timestamp_column": has_ts,
                "has_session_or_ip_column": has_sid,
                "class_counts": counts,
            }
        )
    return {"files_count": len(files), "files": day_summary}


def evaluate_per_day_disjoint_from_train() -> dict[str, Any]:
    """Evaluate frozen active_model.joblib per capture day on rows outside X_train (scaled-feature disjoint)."""
    model_path = BACKEND_DIR / "trained_models" / "active_model.joblib"
    prepared_path = BACKEND_DIR / "dataset" / "prepared" / "cicids2017_prepared.csv"
    raw_dir = BACKEND_DIR / "dataset" / "MachineLearningCVE"

    bundle = joblib.load(model_path)
    model = bundle["model"]
    imputer = bundle["imputer"]
    scaler = bundle["scaler"]
    label_encoder = bundle["label_encoder"]
    feature_columns: list[str] = list(bundle["feature_columns"])
    class_labels: list[str] = list(label_encoder.classes_)
    known_classes = set(class_labels)

    # Reconstruct exact X_train feature hashes from the frozen model's training pipeline
    df_200k, sampling_info = load_csv_datasets_stratified(
        [prepared_path],
        max_rows=200000,
        random_state=42,
    )
    prepared = preprocess_dataset(
        df_200k,
        target_column=sampling_info["target_column"],
        test_size=0.2,
        random_state=42,
    )
    train_df = pd.DataFrame(prepared.X_train, columns=prepared.feature_columns)
    train_hashes = set(pd.util.hash_pandas_object(train_df, index=False).tolist())
    del df_200k, prepared, train_df

    per_day_results = []
    for csv_file in sorted(raw_dir.glob("*.csv")):
        t0 = time.perf_counter()
        raw_cols = list(pd.read_csv(csv_file, nrows=0).columns)
        clean_to_raw = {c.strip(): c for c in raw_cols}
        use_cols = [clean_to_raw[c] for c in feature_columns] + [clean_to_raw["Label"]]

        day_df = pd.read_csv(csv_file, usecols=use_cols)
        day_df.columns = [c.strip() for c in day_df.columns]

        y_raw = day_df["Label"].fillna("").astype(str).str.strip()
        # Normalize known unicode/whitespace variants in CICIDS2017 Web Attack labels if any
        y_raw = y_raw.str.replace("\ufffd", "-", regex=False).str.replace("–", "-", regex=False)
        # Map "Web Attack - ..." variants matching prepare_dataset
        valid_mask = y_raw.isin(known_classes)
        unsupported_labels = sorted(set(y_raw[~valid_mask].unique().tolist()))

        day_df = day_df.loc[valid_mask].copy()
        y_valid = y_raw.loc[valid_mask].to_numpy()

        X_raw = day_df[feature_columns].replace([np.inf, -np.inf], np.nan)
        X_imp = imputer.transform(X_raw).astype(np.float32, copy=False)
        X_scaled = scaler.transform(X_imp).astype(np.float32, copy=False)

        # Exclude any row whose scaled feature vector matches X_train
        day_hashes = pd.util.hash_pandas_object(
            pd.DataFrame(X_scaled, columns=feature_columns), index=False
        ).to_numpy()
        keep_mask = np.array([int(h) not in train_hashes for h in day_hashes], dtype=bool)

        X_eval = X_scaled[keep_mask]
        y_eval = label_encoder.transform(y_valid[keep_mask])

        t_inf0 = time.perf_counter()
        y_pred = model.predict(X_eval)
        inf_ms = (time.perf_counter() - t_inf0) * 1000.0

        present_indices = sorted(set(y_eval.tolist()) | set(y_pred.tolist()))
        present_names = [class_labels[i] for i in present_indices]

        acc = float(accuracy_score(y_eval, y_pred))
        f1_w = float(f1_score(y_eval, y_pred, average="weighted", zero_division=0))
        f1_m = float(f1_score(y_eval, y_pred, labels=present_indices, average="macro", zero_division=0))
        prec_m = float(precision_score(y_eval, y_pred, labels=present_indices, average="macro", zero_division=0))
        rec_m = float(recall_score(y_eval, y_pred, labels=present_indices, average="macro", zero_division=0))

        benign_idx = class_labels.index("BENIGN")
        benign_mask = y_eval == benign_idx
        benign_total = int(benign_mask.sum())
        benign_fp = int((y_pred[benign_mask] != benign_idx).sum()) if benign_total > 0 else 0
        fpr = float(benign_fp / benign_total) if benign_total > 0 else 0.0

        cls_rep = classification_report(
            y_eval,
            y_pred,
            labels=present_indices,
            target_names=present_names,
            output_dict=True,
            zero_division=0,
        )
        cm = confusion_matrix(y_eval, y_pred, labels=present_indices)

        per_day_results.append(
            {
                "filename": csv_file.name,
                "total_valid_rows": int(len(X_scaled)),
                "excluded_train_matching_rows": int(len(X_scaled) - len(X_eval)),
                "evaluated_rows": int(len(X_eval)),
                "unsupported_labels_found": unsupported_labels,
                "inference_time_ms": round(inf_ms, 2),
                "accuracy": round(acc, 6),
                "f1_weighted": round(f1_w, 6),
                "f1_macro_present_classes": round(f1_m, 6),
                "precision_macro_present_classes": round(prec_m, 6),
                "recall_macro_present_classes": round(rec_m, 6),
                "benign_total": benign_total,
                "benign_false_positives": benign_fp,
                "benign_fpr": round(fpr, 6),
                "present_classes": present_names,
                "per_class": {
                    name: {
                        "precision": round(float(cls_rep[name]["precision"]), 4),
                        "recall": round(float(cls_rep[name]["recall"]), 4),
                        "f1": round(float(cls_rep[name]["f1-score"]), 4),
                        "support": int(cls_rep[name]["support"]),
                    }
                    for name in present_names
                },
                "confusion_matrix_present_labels": cm.tolist(),
                "total_elapsed_s": round(time.perf_counter() - t0, 2),
            }
        )

    return {
        "model_sha256": _sha256_file(model_path),
        "prepared_dataset_sha256": _sha256_file(prepared_path),
        "feature_count": len(feature_columns),
        "feature_columns": feature_columns,
        "train_hash_count": len(train_hashes),
        "per_day_evaluations": per_day_results,
    }


def _write_day_fpr_svg(path: Path, day_rows: list[dict[str, Any]]) -> None:
    width, bar_h, gap, top_pad, left_pad, right_pad = 820, 26, 12, 54, 340, 110
    height = top_pad + len(day_rows) * (bar_h + gap) + 28
    chart_w = width - left_pad - right_pad
    max_v = max([r["accuracy"] * 100.0 for r in day_rows] + [100.0])

    lines = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
        '<rect width="100%" height="100%" fill="#0f172a" rx="8"/>',
        '<text x="24" y="34" fill="#f8fafc" font-family="Segoe UI, Arial, sans-serif" font-size="15" font-weight="600">Phase 5.2: Per-Day Non-Training-Row Accuracy (Not Unseen-Day)</text>',
    ]
    for i, r in enumerate(day_rows):
        y = top_pad + i * (bar_h + gap)
        val = round(r["accuracy"] * 100.0, 3)
        w = max(2.0, (val / max_v) * chart_w)
        lbl = r["filename"].replace(".pcap_ISCX.csv", "")
        lines.append(f'<text x="24" y="{y + 18}" fill="#cbd5e1" font-family="Segoe UI, Arial, sans-serif" font-size="11">{lbl}</text>')
        lines.append(f'<rect x="{left_pad}" y="{y}" width="{w:.1f}" height="{bar_h}" fill="#38bdf8" rx="4"/>')
        lines.append(f'<text x="{left_pad + w + 8:.1f}" y="{y + 18}" fill="#f1f5f9" font-family="Consolas, monospace" font-size="11">{val}% (FPR {r["benign_fpr"]:.5f})</text>')
    lines.append("</svg>")
    path.write_text("\n".join(lines), encoding="utf-8")


def main() -> None:
    PLOTS_DIR.mkdir(parents=True, exist_ok=True)
    raw_dir = BACKEND_DIR / "dataset" / "MachineLearningCVE"

    print("1. Inspecting CICIDS2017 capture-day provenance...")
    provenance = inspect_capture_days(raw_dir)

    print("2. Evaluating frozen active_model.joblib per capture day (excluding X_train matches)...")
    eval_res = evaluate_per_day_disjoint_from_train()

    out = {
        "environment": {
            "python": platform.python_version(),
            "os": platform.platform(),
            "random_seed": 42,
        },
        "provenance": provenance,
        "evaluation": eval_res,
        "true_unseen_day_feasible_for_frozen_model": False,
        "reason": (
            "active_model.joblib was trained on a 160,000-row stratified 80% split from "
            "cicids2017_prepared.csv, which merges all 8 capture-day files (Monday through Friday). "
            "Therefore, no capture day in CICIDS2017 is unseen by the frozen model."
        ),
    }

    (PHASE52_DIR / "phase5_2_results.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    _write_day_fpr_svg(PLOTS_DIR / "phase5_2_per_day_accuracy.svg", eval_res["per_day_evaluations"])
    print("DONE! Saved phase5_2_results.json")


if __name__ == "__main__":
    main()
