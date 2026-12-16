"""Phase 10B: Strict Unseen-Day Generalization Experiment (Monday Excluded).

Trains an isolated XGBoost model on the 7 non-Monday CICIDS2017 capture-day CSVs,
stores all artifacts in backend/trained_models/experiments/phase10b/, and evaluates
both the experimental model and the frozen active model on unseen Monday traffic
with exact training-row hash exclusion.
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import platform
import sys
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split

PROJECT_ROOT = Path(__file__).resolve().parents[3]
BACKEND_DIR = PROJECT_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from ml.preprocessing import (  # noqa: E402
    NON_FEATURE_COLUMNS,
    load_csv_datasets_stratified,
)
from ml.train_model import train_intrusion_model  # noqa: E402

DATASET_DIR = BACKEND_DIR / "dataset" / "MachineLearningCVE"
PREPARED_CSV = BACKEND_DIR / "dataset" / "prepared" / "cicids2017_prepared.csv"
ACTIVE_MODEL_PATH = BACKEND_DIR / "trained_models" / "active_model.joblib"
EXP_MODELS_DIR = BACKEND_DIR / "trained_models" / "experiments" / "phase10b"
RESULTS_DIR = PROJECT_ROOT / "documentation" / "research" / "phase10"

MONDAY_FILENAME = "Monday-WorkingHours.pcap_ISCX.csv"


def sha256_file(path: Path) -> str:
    """Return uppercase SHA-256 hex digest for a file."""
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest().upper()


def _prepare_raw_feature_frame(
    df: pd.DataFrame,
    feature_columns: list[str],
    target_column: str = "Label",
) -> tuple[pd.DataFrame, pd.Series]:
    """Match preprocessing.py float64 coercion and deduplication before scaling."""
    working = df.copy()
    working.columns = [str(c).strip() for c in working.columns]

    X = working[feature_columns].copy()
    for col in feature_columns:
        X[col] = pd.to_numeric(X[col], errors="coerce")
    X = X.replace([np.inf, -np.inf], np.nan).astype(np.float64)
    y = working[target_column].astype(str).str.strip()
    return X, y


def _reconstruct_train_hashes(
    dataset_path: Path | list[Path],
    feature_columns: list[str],
    max_rows: int = 200_000,
    test_size: float = 0.2,
    random_state: int = 42,
) -> tuple[set[int], dict[str, Any]]:
    """Reconstruct exact X_train float64 row hashes using the pipeline split."""
    df, sampling_info = load_csv_datasets_stratified(
        dataset_path,
        max_rows=max_rows,
        random_state=random_state,
    )
    target_col = sampling_info["target_column"]
    X, y = _prepare_raw_feature_frame(df, feature_columns, target_col)

    # Match preprocess_dataset deduplication in float64
    dedup_mask = ~X.duplicated(keep="first")
    X_dedup = X.loc[dedup_mask].reset_index(drop=True)
    y_dedup = y.loc[dedup_mask].reset_index(drop=True)

    X_train, _, y_train, _ = train_test_split(
        X_dedup,
        y_dedup,
        test_size=test_size,
        stratify=y_dedup,
        random_state=random_state,
    )
    hashes = set(pd.util.hash_pandas_object(X_train, index=False).tolist())
    info = {
        "sampled_rows": int(len(df)),
        "dedup_rows": int(len(X_dedup)),
        "duplicates_removed": int(len(X) - len(X_dedup)),
        "train_rows": int(len(X_train)),
        "unique_train_hashes": int(len(hashes)),
    }
    return hashes, info


def _evaluate_bundle_on_benign_frame(
    bundle: dict[str, Any],
    X_raw: pd.DataFrame,
    y_true_labels: pd.Series,
) -> dict[str, Any]:
    """Run transform-only preprocessing + prediction using a model bundle."""
    feature_cols: list[str] = list(bundle["feature_columns"])
    X_aligned = X_raw[feature_cols].copy()

    imputer = bundle["imputer"]
    scaler = bundle["scaler"]
    label_encoder = bundle["label_encoder"]
    model = bundle["model"]

    X_imp = imputer.transform(X_aligned)
    X_scaled = scaler.transform(X_imp)

    y_pred_idx = model.predict(X_scaled)
    y_pred_labels = label_encoder.inverse_transform(y_pred_idx)

    total = int(len(y_true_labels))
    is_true_benign = y_true_labels == "BENIGN"
    is_pred_benign = pd.Series(y_pred_labels, index=y_true_labels.index) == "BENIGN"

    tn = int((is_true_benign & is_pred_benign).sum())
    fp = int((is_true_benign & ~is_pred_benign).sum())
    fpr = float(fp / total) if total > 0 else 0.0
    specificity = float(tn / total) if total > 0 else 0.0

    fp_labels = pd.Series(y_pred_labels)[(is_true_benign & ~is_pred_benign).values]
    fp_breakdown = dict(
        sorted(Counter(str(lbl) for lbl in fp_labels).items(), key=lambda kv: (-kv[1], kv[0]))
    )

    return {
        "model_name": bundle.get("metadata", {}).get("model_name"),
        "evaluated_rows": total,
        "true_negatives_benign": tn,
        "false_positives_attack": fp,
        "fpr": fpr,
        "specificity": specificity,
        "benign_recall": specificity,
        "fp_attack_class_breakdown": fp_breakdown,
    }


def main() -> None:
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    EXP_MODELS_DIR.mkdir(parents=True, exist_ok=True)

    all_csvs = sorted(DATASET_DIR.glob("*.csv"))
    monday_csv = DATASET_DIR / MONDAY_FILENAME
    seven_day_csvs = [p for p in all_csvs if p.name != MONDAY_FILENAME]
    assert len(seven_day_csvs) == 7, f"Expected 7 non-Monday CSVs, found {len(seven_day_csvs)}"
    assert monday_csv.exists(), f"Missing {monday_csv}"

    config = {
        "experiment": "Phase 10B - Strict Unseen-Day Generalization (Monday Excluded)",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "excluded_day": MONDAY_FILENAME,
        "training_days": [p.name for p in seven_day_csvs],
        "algorithm": "xgboost",
        "model_name": "cicids2017_xgb_phase10b_no_monday",
        "max_rows": 200_000,
        "test_size": 0.2,
        "random_state": 42,
        "run_cv": True,
        "output_dir": str(EXP_MODELS_DIR),
        "active_model_path": str(ACTIVE_MODEL_PATH),
        "environment": {
            "python": platform.python_version(),
            "platform": platform.platform(),
        },
    }
    (RESULTS_DIR / "phase10b_config.json").write_text(
        json.dumps(config, indent=2), encoding="utf-8"
    )

    # 1. Train isolated 7-day XGBoost model (or load existing if already trained in EXP_MODELS_DIR)
    exp_eval_path = EXP_MODELS_DIR / "latest_evaluation.json"
    exp_active_path = EXP_MODELS_DIR / "active_model.joblib"
    if exp_eval_path.exists() and exp_active_path.exists():
        meta = json.loads(exp_eval_path.read_text(encoding="utf-8"))
        versioned = sorted(EXP_MODELS_DIR.glob("cicids2017_xgb_phase10b_no_monday_*.joblib"))
        train_result = {
            "artifact_path": str(versioned[-1]) if versioned else str(exp_active_path),
            **meta,
        }
    else:
        train_result = train_intrusion_model(
            dataset_path=seven_day_csvs,
            algorithm="xgboost",
            model_name="cicids2017_xgb_phase10b_no_monday",
            test_size=0.2,
            max_rows=200_000,
            output_dir=EXP_MODELS_DIR,
            run_cv=True,
        )

    exp_bundle = joblib.load(EXP_MODELS_DIR / "active_model.joblib")
    active_bundle = joblib.load(ACTIVE_MODEL_PATH)
    feature_columns = list(exp_bundle["feature_columns"])
    assert feature_columns == list(active_bundle["feature_columns"]), (
        "Feature column mismatch between experimental and active models"
    )

    # 2. Reconstruct X_train hashes for exact training-row exclusion
    exp_train_hashes, exp_hash_info = _reconstruct_train_hashes(
        seven_day_csvs, feature_columns=feature_columns, max_rows=200_000
    )
    active_train_hashes, active_hash_info = _reconstruct_train_hashes(
        PREPARED_CSV, feature_columns=feature_columns, max_rows=200_000
    )

    # 3. Load unseen Monday CSV and exclude exact training-row matches
    monday_df = pd.read_csv(monday_csv, low_memory=False)
    monday_raw_rows = int(len(monday_df))
    X_mon, y_mon = _prepare_raw_feature_frame(monday_df, feature_columns, "Label")

    mon_hashes = pd.util.hash_pandas_object(X_mon, index=False)
    in_exp_train = mon_hashes.isin(exp_train_hashes)
    in_active_train = mon_hashes.isin(active_train_hashes)
    in_either_train = in_exp_train | in_active_train

    eligible_mask = ~in_either_train
    X_mon_eligible = X_mon.loc[eligible_mask].reset_index(drop=True)
    y_mon_eligible = y_mon.loc[eligible_mask].reset_index(drop=True)

    # Also compute unique eligible rows for transparency
    unique_eligible_mask = ~X_mon_eligible.duplicated(keep="first")
    X_mon_eligible_unique = X_mon_eligible.loc[unique_eligible_mask].reset_index(drop=True)
    y_mon_eligible_unique = y_mon_eligible.loc[unique_eligible_mask].reset_index(drop=True)

    # 4. Evaluate both models on the exact same eligible Monday rows
    exp_mon_eval = _evaluate_bundle_on_benign_frame(exp_bundle, X_mon_eligible, y_mon_eligible)
    active_mon_eval = _evaluate_bundle_on_benign_frame(active_bundle, X_mon_eligible, y_mon_eligible)

    exp_mon_unique_eval = _evaluate_bundle_on_benign_frame(
        exp_bundle, X_mon_eligible_unique, y_mon_eligible_unique
    )
    active_mon_unique_eval = _evaluate_bundle_on_benign_frame(
        active_bundle, X_mon_eligible_unique, y_mon_eligible_unique
    )

    results = {
        "config": config,
        "seven_day_training_summary": {
            "artifact_path": train_result["artifact_path"],
            "raw_rows": train_result["raw_rows"],
            "dataset_rows": train_result["dataset_rows"],
            "duplicates_removed": train_result["duplicates_removed"],
            "feature_count": train_result["feature_count"],
            "sampling_info": train_result["sampling_info"],
            "class_distribution": train_result["class_distribution"],
            "train_support": train_result["train_support"],
            "test_support": train_result["test_support"],
            "seven_day_holdout_metrics": train_result["metrics"],
            "seven_day_grouped_evaluation": train_result["grouped_evaluation"],
            "seven_day_cross_validation": train_result["cross_validation"],
        },
        "train_hash_reconstruction": {
            "experimental_7day": exp_hash_info,
            "active_8day": active_hash_info,
        },
        "monday_filtering": {
            "monday_raw_rows": monday_raw_rows,
            "monday_label_counts": dict(Counter(y_mon.tolist())),
            "excluded_matching_7day_train": int(in_exp_train.sum()),
            "excluded_matching_active_train": int(in_active_train.sum()),
            "excluded_union_either_train": int(in_either_train.sum()),
            "eligible_monday_rows": int(len(X_mon_eligible)),
            "eligible_monday_unique_rows": int(len(X_mon_eligible_unique)),
            "eligible_monday_internal_duplicates": int(
                len(X_mon_eligible) - len(X_mon_eligible_unique)
            ),
        },
        "monday_evaluation_all_eligible": {
            "experimental_7day_model": exp_mon_eval,
            "frozen_active_model": active_mon_eval,
        },
        "monday_evaluation_unique_eligible": {
            "experimental_7day_model": exp_mon_unique_eval,
            "frozen_active_model": active_mon_unique_eval,
        },
    }

    out_path = RESULTS_DIR / "phase10b_results.json"
    out_path.write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(f"Saved Phase 10B results to: {out_path}")
    print(json.dumps({
        "monday_filtering": results["monday_filtering"],
        "monday_evaluation_all_eligible": results["monday_evaluation_all_eligible"],
        "monday_evaluation_unique_eligible": results["monday_evaluation_unique_eligible"],
    }, indent=2))


if __name__ == "__main__":
    main()
