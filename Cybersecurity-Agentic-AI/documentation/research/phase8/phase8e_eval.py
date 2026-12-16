"""Phase 8E read-only day-level evaluation with exact 160,000 training-row verification."""

import gc
import json
from pathlib import Path
import sys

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
from sklearn.model_selection import train_test_split

BACKEND_DIR = Path(r"C:\Users\kolik\OneDrive\Documents\Major\Cybersecurity-Agentic-AI\backend")
sys.path.insert(0, str(BACKEND_DIR))

from ml.predict import load_trained_bundle  # noqa: E402
from ml.prepare_dataset import normalize_cicids_label  # noqa: E402
from ml.preprocessing import BENIGN_LABELS, load_csv_datasets_stratified, preprocess_dataset  # noqa: E402

PREPARED_CSV = BACKEND_DIR / "dataset" / "prepared" / "cicids2017_prepared.csv"
RAW_DIR = BACKEND_DIR / "dataset" / "MachineLearningCVE"
OUT_JSON = Path(
    r"C:\Users\kolik\.gemini\antigravity\brain\e7941411-ce15-40eb-bb97-432788336987\scratch\phase8e_results.json"
)


def _hash_frame(feat_df: pd.DataFrame, labels: np.ndarray) -> np.ndarray:
    tmp = feat_df.copy()
    tmp["_lbl_"] = labels
    return pd.util.hash_pandas_object(tmp, index=False).to_numpy()


def main() -> None:
    bundle = load_trained_bundle()
    meta = bundle["metadata"]
    feat_cols: list[str] = bundle["feature_columns"]
    class_labels = [str(c) for c in bundle["label_encoder"].classes_]
    benign_indices = {i for i, lbl in enumerate(class_labels) if lbl.strip().lower() in BENIGN_LABELS}

    # Step 1: Reconstruct exact 200k sample & 160k train / 40k test split
    df, sampling_info = load_csv_datasets_stratified(
        PREPARED_CSV,
        target_column=meta.get("target_column", "Label"),
        max_rows=200000,
    )
    prepared = preprocess_dataset(df, test_size=0.2, target_column=sampling_info["target_column"])

    # Verify exact match against frozen bundle metadata & transformers
    assert prepared.feature_columns == feat_cols, "Feature columns mismatch!"
    assert prepared.train_support == meta["train_support"], "Train support mismatch!"
    assert prepared.test_support == meta["test_support"], "Test support mismatch!"
    assert np.allclose(prepared.imputer.statistics_, bundle["imputer"].statistics_, rtol=1e-6, atol=1e-6), "Imputer mismatch!"
    assert np.allclose(prepared.scaler.mean_, bundle["scaler"].mean_, rtol=1e-6, atol=1e-6), "Scaler mean mismatch!"

    y_holdout_pred = bundle["model"].predict(prepared.X_test)
    holdout_acc = round(float(accuracy_score(prepared.y_test, y_holdout_pred)), 6)
    holdout_macro_f1 = round(float(f1_score(prepared.y_test, y_holdout_pred, labels=list(range(len(class_labels))), average="macro", zero_division=0)), 6)
    assert holdout_acc == meta["metrics"]["accuracy"], f"Holdout acc mismatch: {holdout_acc} != {meta['metrics']['accuracy']}"
    assert holdout_macro_f1 == meta["metrics"]["macro_f1"], f"Holdout macro_f1 mismatch: {holdout_macro_f1} != {meta['metrics']['macro_f1']}"

    # Now reconstruct the exact unscaled float64 X_train_df hashes (before imputation/scaling)
    # Using the identical drop_duplicates + train_test_split sequence from preprocess_dataset
    work_df = df[feat_cols].copy()
    work_df.replace([np.inf, -np.inf], np.nan, inplace=True)
    for col in work_df.columns:
        if not pd.api.types.is_numeric_dtype(work_df[col]):
            work_df[col] = pd.to_numeric(work_df[col], errors="coerce").astype(np.float64)
        else:
            work_df[col] = work_df[col].astype(np.float64)
    work_df["_tmp_target_"] = df[sampling_info["target_column"]].astype(str).str.strip().values
    work_df = work_df.drop_duplicates().reset_index(drop=True)
    y_all_raw = work_df.pop("_tmp_target_").to_numpy()

    X_tr_raw_df, X_te_raw_df, y_tr_raw, y_te_raw = train_test_split(
        work_df, y_all_raw, test_size=0.2, random_state=42, stratify=y_all_raw
    )
    assert len(X_tr_raw_df) == 160000 and len(X_te_raw_df) == 40000
    train_hashes = set(int(h) for h in _hash_frame(X_tr_raw_df, y_tr_raw))
    test_hashes = set(int(h) for h in _hash_frame(X_te_raw_df, y_te_raw))

    del df, work_df, X_tr_raw_df, X_te_raw_df, prepared
    gc.collect()

    reconstruction_verification = {
        "verified": True,
        "train_rows_reconstructed": 160000,
        "unique_train_hashes": len(train_hashes),
        "test_rows_reconstructed": 40000,
        "unique_test_hashes": len(test_hashes),
        "holdout_accuracy_match": holdout_acc,
        "holdout_macro_f1_match": holdout_macro_f1,
    }

    # Step 2: Evaluate Monday, Tuesday, and Friday-PortScan
    day_files = [
        ("Monday", RAW_DIR / "Monday-WorkingHours.pcap_ISCX.csv"),
        ("Tuesday", RAW_DIR / "Tuesday-WorkingHours.pcap_ISCX.csv"),
        ("Friday-PortScan", RAW_DIR / "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv"),
    ]

    day_results = {}
    for day_name, csv_path in day_files:
        raw_df = pd.read_csv(csv_path, low_memory=False)
        raw_df.columns = [str(c).strip() for c in raw_df.columns]
        raw_count = len(raw_df)

        labels_norm = raw_df["Label"].map(normalize_cicids_label)
        valid_lbl_mask = labels_norm != ""
        day_feat = raw_df.loc[valid_lbl_mask, feat_cols].copy()
        day_lbls = labels_norm.loc[valid_lbl_mask].to_numpy()
        day_feat.replace([np.inf, -np.inf], np.nan, inplace=True)
        for col in day_feat.columns:
            day_feat[col] = pd.to_numeric(day_feat[col], errors="coerce").astype(np.float64)

        # Deduplicate exact duplicates within the day CSV
        day_feat["_tmp_lbl_"] = day_lbls
        before_dedup = len(day_feat)
        day_feat = day_feat.drop_duplicates().reset_index(drop=True)
        exact_dups_in_day = before_dedup - len(day_feat)
        day_lbls_dedup = day_feat.pop("_tmp_lbl_").to_numpy()

        # Exclude ONLY exact matches in the 160,000 training hashes (keep 40k test rows)
        day_hashes = _hash_frame(day_feat, day_lbls_dedup)
        train_match_mask = np.array([int(h) in train_hashes for h in day_hashes], dtype=bool)
        test_match_count = int(sum(1 for h in day_hashes if int(h) in test_hashes))
        excluded_train_matches = int(train_match_mask.sum())

        eval_feat = day_feat.loc[~train_match_mask]
        eval_lbls = day_lbls_dedup[~train_match_mask]

        X_imp = bundle["imputer"].transform(eval_feat).astype(np.float32, copy=False)
        X_scaled = bundle["scaler"].transform(X_imp).astype(np.float32, copy=False)
        y_pred = bundle["model"].predict(X_scaled)
        y_true = bundle["label_encoder"].transform(eval_lbls)

        present_indices = sorted(set(int(v) for v in np.unique(np.concatenate([y_true, y_pred]))))
        present_names = [class_labels[i] for i in present_indices]

        acc = round(float(accuracy_score(y_true, y_pred)), 6)
        w_f1 = round(float(f1_score(y_true, y_pred, labels=present_indices, average="weighted", zero_division=0)), 6)
        # Macro F1 over classes actually present in ground truth for that day
        gt_indices = sorted(set(int(v) for v in np.unique(y_true)))
        gt_macro_f1 = round(float(f1_score(y_true, y_pred, labels=gt_indices, average="macro", zero_division=0)), 6)

        rep = classification_report(
            y_true, y_pred, labels=present_indices, target_names=present_names, output_dict=True, zero_division=0
        )
        per_class = {
            lbl: {
                "precision": round(float(rep[lbl]["precision"]), 6),
                "recall": round(float(rep[lbl]["recall"]), 6),
                "f1": round(float(rep[lbl]["f1-score"]), 6),
                "support": int(rep[lbl]["support"]),
            }
            for lbl in present_names
        }
        cm = confusion_matrix(y_true, y_pred, labels=present_indices).tolist()

        # Binary attack vs benign metrics
        y_true_atk = np.array([0 if int(v) in benign_indices else 1 for v in y_true])
        y_pred_atk = np.array([0 if int(v) in benign_indices else 1 for v in y_pred])
        tp = int(np.sum((y_true_atk == 1) & (y_pred_atk == 1)))
        fn = int(np.sum((y_true_atk == 1) & (y_pred_atk == 0)))
        fp = int(np.sum((y_true_atk == 0) & (y_pred_atk == 1)))
        tn = int(np.sum((y_true_atk == 0) & (y_pred_atk == 0)))
        fpr = round(float(fp / (fp + tn)), 6) if (fp + tn) > 0 else None
        fnr = round(float(fn / (fn + tp)), 6) if (fn + tp) > 0 else None
        atk_recall = round(float(tp / (tp + fn)), 6) if (tp + fn) > 0 else None

        day_results[day_name] = {
            "raw_rows": raw_count,
            "exact_duplicates_within_day_removed": exact_dups_in_day,
            "unique_day_rows": len(day_lbls_dedup),
            "excluded_exact_train_matches": excluded_train_matches,
            "retained_holdout_test_matches": test_match_count,
            "evaluated_rows": len(eval_lbls),
            "accuracy": acc,
            "weighted_f1": w_f1,
            "macro_f1_present_gt_classes": gt_macro_f1,
            "binary_malicious_recall": atk_recall,
            "false_positive_rate": fpr,
            "false_negative_rate": fnr,
            "binary_counts": {"tp": tp, "fn": fn, "fp": fp, "tn": tn},
            "present_labels": present_names,
            "per_class_metrics": per_class,
            "confusion_matrix": cm,
        }
        del raw_df, day_feat, eval_feat, X_imp, X_scaled
        gc.collect()

    out = {"reconstruction_verification": reconstruction_verification, "days": day_results}
    OUT_JSON.write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
