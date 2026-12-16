"""Model loading and real-time intrusion prediction helpers."""

import json
from pathlib import Path
import time
from typing import Any

import joblib
import numpy as np
import pandas as pd

from config import get_settings
from ml.preprocessing import BENIGN_LABELS, map_attack_category

_MODEL_CACHE: dict[str, Any] = {
    "path": None,
    "mtime": None,
    "bundle": None,
}


def get_active_model_path() -> Path:
    """Return path to the active serialized model bundle."""
    settings = get_settings()
    return settings.resolved_trained_models_dir / "active_model.joblib"


def load_trained_bundle(model_path: str | Path | None = None) -> dict[str, Any]:
    """Load the serialized model bundle from disk with mtime-aware caching."""
    target = Path(model_path) if model_path else get_active_model_path()
    if not target.is_file():
        raise FileNotFoundError(
            f"No trained ML model found at {target}. Train a model first via POST /api/ml/train."
        )

    mtime = target.stat().st_mtime
    if (
        _MODEL_CACHE["bundle"] is not None
        and _MODEL_CACHE["path"] == str(target)
        and _MODEL_CACHE["mtime"] == mtime
    ):
        return _MODEL_CACHE["bundle"]

    bundle = joblib.load(target)
    _MODEL_CACHE["path"] = str(target)
    _MODEL_CACHE["mtime"] = mtime
    _MODEL_CACHE["bundle"] = bundle
    return bundle


def get_latest_evaluation_summary() -> dict[str, Any] | None:
    """Read the latest persisted model evaluation metrics if available."""
    settings = get_settings()
    eval_path = settings.resolved_trained_models_dir / "latest_evaluation.json"
    if not eval_path.is_file():
        return None
    return json.loads(eval_path.read_text(encoding="utf-8"))


def predict_event(
    features: dict[str, Any],
    model_path: str | Path | None = None,
) -> dict[str, Any]:
    """Run inference on a single network event feature dictionary using the trained model."""
    bundle = load_trained_bundle(model_path)
    model = bundle["model"]
    imputer = bundle["imputer"]
    scaler = bundle["scaler"]
    label_encoder = bundle["label_encoder"]
    feature_columns: list[str] = bundle["feature_columns"]
    metadata: dict[str, Any] = bundle.get("metadata", {})

    # Align incoming dictionary keys (trimmed) onto exact training feature order.
    normalized_input = {str(k).strip(): v for k, v in features.items()}
    row_dict: dict[str, float] = {}
    populated_feature_count = 0
    for col in feature_columns:
        val = normalized_input.get(col, np.nan)
        try:
            numeric_val = float(val) if val is not None and val != "" else np.nan
        except (TypeError, ValueError):
            numeric_val = np.nan
        if np.isinf(numeric_val):
            numeric_val = np.nan
        if not np.isnan(numeric_val):
            populated_feature_count += 1
        row_dict[col] = numeric_val

    total_feature_count = len(feature_columns)
    imputed_feature_count = total_feature_count - populated_feature_count
    feature_coverage_percentage = (
        round((populated_feature_count / total_feature_count) * 100.0, 2)
        if total_feature_count > 0
        else 0.0
    )
    incomplete_feature_coverage = populated_feature_count < total_feature_count
    low_feature_coverage = total_feature_count > 0 and feature_coverage_percentage < 50.0
    if low_feature_coverage:
        feature_coverage_warning: str | None = (
            f"Low feature coverage ({populated_feature_count}/{total_feature_count}, "
            f"{feature_coverage_percentage}%): {imputed_feature_count} missing features were "
            "median-imputed; prediction is not equivalent to full-feature CICIDS2017 inference."
        )
    elif incomplete_feature_coverage:
        feature_coverage_warning = (
            f"Partial feature coverage ({populated_feature_count}/{total_feature_count}, "
            f"{feature_coverage_percentage}%): {imputed_feature_count} missing features were "
            "median-imputed."
        )
    else:
        feature_coverage_warning = None

    row_df = pd.DataFrame([row_dict], columns=feature_columns)

    start_ns = time.perf_counter_ns()
    X_imp = imputer.transform(row_df)
    X_scaled = scaler.transform(X_imp)

    pred_idx = int(model.predict(X_scaled)[0])
    predicted_label = str(label_encoder.inverse_transform([pred_idx])[0])

    if hasattr(model, "predict_proba"):
        probs = model.predict_proba(X_scaled)[0]
        class_labels = [str(lbl) for lbl in label_encoder.classes_]
        class_probabilities = {
            lbl: round(float(prob), 6) for lbl, prob in zip(class_labels, probs)
        }
        confidence = float(np.max(probs))
    else:
        class_probabilities = {predicted_label: 1.0}
        confidence = 1.0

    elapsed_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
    attack_category = map_attack_category(predicted_label)
    is_malicious = predicted_label.strip().lower() not in BENIGN_LABELS

    return {
        "model_name": metadata.get("model_name", type(model).__name__),
        "model_version": metadata.get("model_version", "1.0.0"),
        "algorithm": metadata.get("algorithm", "unknown"),
        "predicted_label": predicted_label,
        "attack_category": attack_category,
        "is_malicious": is_malicious,
        "confidence": round(confidence, 6),
        "class_probabilities": class_probabilities,
        "inference_time_ms": round(elapsed_ms, 3),
        "total_feature_count": total_feature_count,
        "populated_feature_count": populated_feature_count,
        "imputed_feature_count": imputed_feature_count,
        "feature_coverage_percentage": feature_coverage_percentage,
        "incomplete_feature_coverage": incomplete_feature_coverage,
        "low_feature_coverage": low_feature_coverage,
        "feature_coverage_warning": feature_coverage_warning,
    }
