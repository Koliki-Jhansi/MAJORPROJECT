"""Model training pipeline supporting Random Forest, XGBoost, and multi-CSV stratified sampling."""

from datetime import datetime, timezone
import gc
import json
from pathlib import Path
from typing import Any, Literal, Sequence

import joblib
from sklearn.ensemble import RandomForestClassifier

from config import get_settings
from ml.evaluate import (
    evaluate_grouped_predictions,
    evaluate_predictions,
    run_stratified_cross_validation,
)
from ml.preprocessing import (
    inspect_dataset,
    load_csv_datasets_stratified,
    preprocess_dataset,
)

AlgorithmType = Literal["random_forest", "xgboost"]


def _build_classifier(
    algorithm: AlgorithmType,
    num_classes: int,
    random_state: int = 42,
    n_jobs: int = 2,
):
    """Instantiate the configured Scikit-learn or XGBoost classifier with bounded parallelism."""
    if algorithm == "random_forest":
        return RandomForestClassifier(
            n_estimators=150,
            max_depth=24,
            min_samples_split=4,
            class_weight="balanced_subsample",
            n_jobs=n_jobs,
            random_state=random_state,
        )
    if algorithm == "xgboost":
        from xgboost import XGBClassifier

        objective = "multi:softprob" if num_classes > 2 else "binary:logistic"
        return XGBClassifier(
            n_estimators=150,
            max_depth=8,
            learning_rate=0.1,
            objective=objective,
            eval_metric="mlogloss" if num_classes > 2 else "logloss",
            n_jobs=n_jobs,
            random_state=random_state,
        )
    raise ValueError(f"Unsupported algorithm: {algorithm}")


def train_intrusion_model(
    dataset_path: str | Path | Sequence[str | Path],
    algorithm: AlgorithmType = "random_forest",
    model_name: str | None = None,
    test_size: float = 0.2,
    max_rows: int | None = None,
    target_column: str | None = None,
    output_dir: str | Path | None = None,
    n_jobs: int | None = None,
    run_cv: bool = True,
) -> dict[str, Any]:
    """Load CSV(s) with stratified sampling, preprocess without leakage, train, evaluate, and save."""
    settings = get_settings()
    resolved_n_jobs = n_jobs if n_jobs is not None else settings.ml_n_jobs
    models_dir = Path(output_dir) if output_dir else settings.resolved_trained_models_dir
    models_dir.mkdir(parents=True, exist_ok=True)

    df, sampling_info = load_csv_datasets_stratified(
        dataset_path,
        target_column=target_column,
        max_rows=max_rows,
    )
    resolved_target = sampling_info["target_column"]
    inspection = inspect_dataset(df, target_column=resolved_target)
    prepared = preprocess_dataset(df, test_size=test_size, target_column=resolved_target)

    cross_validation: dict[str, Any] | None = None
    if run_cv:
        cross_validation = run_stratified_cross_validation(
            df=df,
            feature_columns=prepared.feature_columns,
            target_column=resolved_target,
            classifier_factory=lambda num_cls: _build_classifier(
                algorithm, num_classes=num_cls, n_jobs=resolved_n_jobs
            ),
            n_splits=5,
        )

    # Release raw sampled DataFrame before final model fitting to minimize peak RAM.
    del df
    gc.collect()

    class_labels = [str(lbl) for lbl in prepared.label_encoder.classes_]
    classifier = _build_classifier(
        algorithm,
        num_classes=len(class_labels),
        n_jobs=resolved_n_jobs,
    )
    classifier.fit(prepared.X_train, prepared.y_train)

    y_pred = classifier.predict(prepared.X_test)
    metrics = evaluate_predictions(prepared.y_test, y_pred, class_labels)
    grouped_evaluation = evaluate_grouped_predictions(prepared.y_test, y_pred, class_labels)

    timestamp_tag = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    resolved_name = model_name or f"ids_{algorithm}"
    artifact_filename = f"{resolved_name}_{timestamp_tag}.joblib"
    artifact_path = models_dir / artifact_filename
    active_path = models_dir / "active_model.joblib"

    source_files = sampling_info.get("source_files", [])
    dataset_label = ", ".join(source_files) if len(source_files) <= 3 else f"{len(source_files)} CSV files"

    metadata = {
        "model_name": resolved_name,
        "model_version": timestamp_tag,
        "algorithm": algorithm,
        "n_jobs": resolved_n_jobs,
        "dataset_name": dataset_label,
        "source_files": source_files,
        "target_column": prepared.target_column,
        "sampling_info": sampling_info,
        "dataset_rows": prepared.total_rows_cleaned,
        "raw_rows": prepared.total_rows_raw,
        "duplicates_removed": prepared.duplicates_removed,
        "feature_count": len(prepared.feature_columns),
        "class_distribution": prepared.class_distribution,
        "train_support": prepared.train_support,
        "test_support": prepared.test_support,
        "inspection": inspection,
        "metrics": metrics,
        "grouped_evaluation": grouped_evaluation,
        "cross_validation": cross_validation,
        "trained_at": datetime.now(timezone.utc).isoformat(),
    }

    bundle = {
        "model": classifier,
        "imputer": prepared.imputer,
        "scaler": prepared.scaler,
        "label_encoder": prepared.label_encoder,
        "feature_columns": prepared.feature_columns,
        "metadata": metadata,
    }

    joblib.dump(bundle, artifact_path)
    joblib.dump(bundle, active_path)

    eval_summary_path = models_dir / "latest_evaluation.json"
    eval_summary_path.write_text(json.dumps(metadata, indent=2), encoding="utf-8")

    return {
        "artifact_path": str(artifact_path),
        "active_model_path": str(active_path),
        "evaluation_path": str(eval_summary_path),
        **metadata,
    }
