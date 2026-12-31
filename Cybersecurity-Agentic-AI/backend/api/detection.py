"""Machine learning dataset management, training, prediction, and evaluation API router."""

import io
from pathlib import Path
from typing import Any, Literal

import pandas as pd
from fastapi import APIRouter, Depends, File, HTTPException, Query, Response, UploadFile, status
from pydantic import BaseModel, Field, model_validator
from sqlalchemy import func
from sqlalchemy.orm import Session

from agents.risk_agent import RiskAssessmentAgent
from config import get_settings
from database.connection import get_db
from database.models import (
    DetectionResult,
    Incident,
    Investigation,
    ModelTrainingHistory,
    NetworkEvent,
    ResponseAction,
    RiskAssessment,
    User,
)
from ml.feature_mapper import normalize_and_derive_features
from ml.nlp_classifier import analyze_incident_description, load_nlp_bundle
from ml.predict import get_latest_evaluation_summary, load_trained_bundle, predict_event
from ml.prepare_dataset import PreparationInProgressError, prepare_cicids_dataset
from ml.preprocessing import inspect_csv_file
from ml.train_model import train_intrusion_model
from services.auth_service import get_current_user
from services.dataset_compatibility_service import (
    CompatibilityValidationError,
    analyze_uploaded_dataset,
    export_compatibility_report_csv,
    sanitize_upload_filename,
)
from services.event_persistence import require_ingestion_role
from services.threat_guidance import (
    build_manual_detection_response_guide,
    build_response_guide,
    build_threat_explanation,
    derive_threat_status_label,
)

router = APIRouter(prefix="/api/ml", tags=["Machine Learning"])


class TrainModelRequest(BaseModel):
    """Training job request supporting single CSV, multiple CSVs, and target_column selection."""

    dataset_filename: str | None = Field(default=None, min_length=1, max_length=255)
    dataset_filenames: list[str] | None = Field(default=None, min_length=1)
    target_column: str | None = Field(default=None, max_length=128)
    algorithm: Literal["random_forest", "xgboost"] = "random_forest"
    model_name: str | None = Field(default=None, max_length=64)
    test_size: float = Field(default=0.2, ge=0.1, le=0.4)
    max_rows: int | None = Field(default=None, ge=20, le=500000)
    n_jobs: int | None = Field(default=None, ge=1, le=16)
    run_cv: bool = True

    @model_validator(mode="after")
    def validate_dataset_selection(self) -> "TrainModelRequest":
        """Ensure at least one dataset source is specified."""
        if not self.dataset_filename and not self.dataset_filenames:
            raise ValueError("Provide either 'dataset_filename' or 'dataset_filenames'.")
        return self


class PredictRequest(BaseModel):
    """Feature vector or existing event_id to run trained ML intrusion detection."""

    event_id: int | None = None
    features: dict[str, Any] = Field(default_factory=dict)


class PrepareDatasetRequest(BaseModel):
    """Request to validate, clean, deduplicate, and combine raw CSV datasets."""

    dataset_filename: str | None = Field(default="all", min_length=1, max_length=255)
    dataset_filenames: list[str] | None = Field(default=None, min_length=1)
    target_column: str | None = Field(default=None, max_length=128)
    output_filename: str = Field(default="cicids2017_prepared.csv", min_length=5, max_length=128)
    deduplicate: bool = True
    chunk_size: int = Field(default=50000, ge=100, le=200000)


def _resolve_training_files(
    dataset_root: Path,
    dataset_filename: str | None,
    dataset_filenames: list[str] | None,
) -> list[Path]:
    """Validate and resolve requested CSV filenames or relative paths inside backend/dataset."""
    if not dataset_root.exists():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Dataset directory does not exist.",
        )

    requested_names: list[str] = []
    if dataset_filenames:
        requested_names.extend(dataset_filenames)
    elif dataset_filename:
        if dataset_filename.strip().lower() in {"all", "*"}:
            all_csvs = sorted(dataset_root.rglob("*.csv"))
            if not all_csvs:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="No CSV datasets found in dataset directory.",
                )
            return all_csvs
        requested_names.append(dataset_filename)

    resolved: list[Path] = []
    seen: set[Path] = set()
    for raw_name in requested_names:
        cleaned_input = raw_name.strip().replace("\\", "/")
        req_path = Path(cleaned_input)
        if not cleaned_input or req_path.is_absolute() or ".." in req_path.parts:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Invalid dataset filename '{raw_name}'. Path traversal is not permitted.",
            )
        if req_path.suffix.lower() != ".csv":
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Unsupported file '{req_path.name}'. Only .csv datasets are supported.",
            )

        candidate = (dataset_root / req_path).resolve()
        if not candidate.is_relative_to(dataset_root):
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid dataset path.")

        if not candidate.is_file() and len(req_path.parts) == 1:
            nested_matches = sorted(dataset_root.rglob(req_path.name))
            if len(nested_matches) == 1 and nested_matches[0].is_file():
                candidate = nested_matches[0].resolve()
            elif len(nested_matches) > 1:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=(
                        f"Multiple CSV files named '{req_path.name}' exist. "
                        "Specify the relative_path (e.g., 'subfolder/file.csv')."
                    ),
                )

        if not candidate.is_file():
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Dataset file '{raw_name}' not found in dataset directory.",
            )
        if candidate not in seen:
            seen.add(candidate)
            resolved.append(candidate)

    return resolved


@router.get("/datasets")
def list_datasets(
    _current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    """List available CSV datasets recursively in backend/dataset with metadata and class counts."""
    settings = get_settings()
    dataset_root = settings.resolved_dataset_dir
    if not dataset_root.exists():
        return {"dataset_dir": str(dataset_root), "count": 0, "datasets": []}

    csv_files = sorted(dataset_root.rglob("*.csv"))
    datasets: list[dict[str, Any]] = []
    for csv_file in csv_files:
        rel_path = csv_file.resolve().relative_to(dataset_root).as_posix()
        try:
            datasets.append(inspect_csv_file(csv_file, relative_to=dataset_root))
        except Exception as exc:
            datasets.append(
                {
                    "filename": csv_file.name,
                    "relative_path": rel_path,
                    "file_size_bytes": int(csv_file.stat().st_size),
                    "file_size_mb": round(csv_file.stat().st_size / (1024 * 1024), 4),
                    "row_count": 0,
                    "column_names": [],
                    "column_count": 0,
                    "available_target_columns": [],
                    "target_column": None,
                    "class_distribution": {},
                    "error": str(exc),
                }
            )

    return {
        "dataset_dir": str(dataset_root),
        "count": len(datasets),
        "datasets": datasets,
    }


@router.post("/train", status_code=status.HTTP_201_CREATED)
def train_model_endpoint(
    payload: TrainModelRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    """Train Random Forest or XGBoost on one or more CSV datasets and store evaluation metrics."""
    settings = get_settings()
    dataset_root = settings.resolved_dataset_dir
    target_paths = _resolve_training_files(
        dataset_root=dataset_root,
        dataset_filename=payload.dataset_filename,
        dataset_filenames=payload.dataset_filenames,
    )

    try:
        result = train_intrusion_model(
            dataset_path=target_paths,
            algorithm=payload.algorithm,
            model_name=payload.model_name,
            test_size=payload.test_size,
            max_rows=payload.max_rows,
            target_column=payload.target_column,
            n_jobs=payload.n_jobs,
            run_cv=payload.run_cv,
        )
    except (ValueError, FileNotFoundError) as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    db.query(ModelTrainingHistory).update({"is_active": False})
    metrics = result["metrics"]
    history_row = ModelTrainingHistory(
        model_name=result["model_name"],
        algorithm=result["algorithm"],
        dataset_name=result["dataset_name"],
        dataset_rows=result["dataset_rows"],
        feature_count=result["feature_count"],
        accuracy=metrics["accuracy"],
        precision_score=metrics["precision"],
        recall_score=metrics["recall"],
        f1_score=metrics["f1_score"],
        false_positive_rate=metrics["false_positive_rate"],
        confusion_matrix=metrics["confusion_matrix"],
        class_labels=metrics["class_labels"],
        artifact_path=result["artifact_path"],
        is_active=True,
        trained_by_id=current_user.id,
    )
    db.add(history_row)
    db.commit()
    db.refresh(history_row)

    return {
        "training_history_id": history_row.id,
        **result,
    }


@router.post("/predict")
def predict_endpoint(
    payload: PredictRequest,
    db: Session = Depends(get_db),
    _current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    """Run real trained-model inference on feature values or an ingested NetworkEvent."""
    features = dict(payload.features)
    event_row: NetworkEvent | None = None

    if payload.event_id is not None:
        event_row = db.get(NetworkEvent, payload.event_id)
        if event_row is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Network event not found.")
        merged = dict(event_row.raw_features or {})
        merged.update(features)
        features = merged

    if not features:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Provide either 'features' or a valid 'event_id'.",
        )

    try:
        prediction = predict_event(features)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc

    if event_row is not None:
        det_row = DetectionResult(
            event_id=event_row.id,
            model_name=prediction["model_name"],
            model_version=prediction["model_version"],
            is_malicious=prediction["is_malicious"],
            predicted_label=prediction["predicted_label"],
            attack_category=prediction["attack_category"],
            confidence=prediction["confidence"],
            class_probabilities=prediction["class_probabilities"],
            inference_time_ms=prediction["inference_time_ms"],
        )
        db.add(det_row)
        db.commit()
        db.refresh(det_row)
        prediction["detection_id"] = det_row.id
        prediction["event_id"] = event_row.id

    return prediction


@router.get("/evaluation")
def get_evaluation_metrics(
    db: Session = Depends(get_db),
    _current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    """Return actual model evaluation metrics from DB history or trained_models artifact."""
    history = (
        db.query(ModelTrainingHistory)
        .order_by(ModelTrainingHistory.is_active.desc(), ModelTrainingHistory.created_at.desc())
        .all()
    )
    if history:
        active = history[0]
        disk_summary = get_latest_evaluation_summary()
        extra_details: dict[str, Any] = {}
        if disk_summary and disk_summary.get("model_name") == active.model_name:
            disk_metrics = disk_summary.get("metrics") or {}
            extra_details = {
                "macro_f1": disk_metrics.get("macro_f1"),
                "weighted_f1": disk_metrics.get("weighted_f1"),
                "zero_support_classes": disk_metrics.get("zero_support_classes", []),
                "per_class_report": disk_metrics.get("per_class_report"),
                "train_support": disk_summary.get("train_support"),
                "test_support": disk_summary.get("test_support"),
                "grouped_evaluation": disk_summary.get("grouped_evaluation"),
                "cross_validation": disk_summary.get("cross_validation"),
                "sampling_info": disk_summary.get("sampling_info"),
            }
        return {
            "source": "database",
            "active_model": {
                "id": active.id,
                "model_name": active.model_name,
                "algorithm": active.algorithm,
                "dataset_name": active.dataset_name,
                "dataset_rows": active.dataset_rows,
                "feature_count": active.feature_count,
                "accuracy": active.accuracy,
                "precision": active.precision_score,
                "recall": active.recall_score,
                "f1_score": active.f1_score,
                "false_positive_rate": active.false_positive_rate,
                "confusion_matrix": active.confusion_matrix,
                "class_labels": active.class_labels,
                "created_at": active.created_at.isoformat(),
                **extra_details,
            },
            "history_count": len(history),
        }

    disk_summary = get_latest_evaluation_summary()
    if disk_summary is not None:
        return {"source": "disk_artifact", "active_model": disk_summary, "history_count": 1}

    raise HTTPException(
        status_code=status.HTTP_404_NOT_FOUND,
        detail="No model training evaluation found yet. Train a model via POST /api/ml/train.",
    )


def _compute_cm_summary(confusion_matrix: list[list[int]] | None) -> tuple[float | None, int | None]:
    """Compute exact macro-F1 and total test support from a persisted confusion matrix."""
    if not confusion_matrix or not isinstance(confusion_matrix, list):
        return None, None
    n = len(confusion_matrix)
    if n == 0:
        return None, None
    f1_scores: list[float] = []
    total_support = 0
    for i in range(n):
        row = confusion_matrix[i] if i < len(confusion_matrix) else []
        if not isinstance(row, list) or len(row) != n:
            return None, None
        total_support += sum(int(v) for v in row)
        tp = int(row[i])
        fp = sum(int(confusion_matrix[r][i]) for r in range(n) if r != i)
        fn = sum(int(row[c]) for c in range(n) if c != i)
        prec = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        rec = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        f1_scores.append((2.0 * prec * rec / (prec + rec)) if (prec + rec) > 0 else 0.0)
    return round(sum(f1_scores) / len(f1_scores), 6), total_support


@router.get("/history")
def list_training_history(
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
    _current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    """Return read-only historical model training runs ordered newest-first without internal paths."""
    total = int(db.query(ModelTrainingHistory).count())
    rows = (
        db.query(ModelTrainingHistory)
        .order_by(ModelTrainingHistory.created_at.desc(), ModelTrainingHistory.id.desc())
        .limit(limit)
        .all()
    )
    items: list[dict[str, Any]] = []
    for row in rows:
        macro_f1, test_support_total = _compute_cm_summary(row.confusion_matrix)
        items.append(
            {
                "id": row.id,
                "model_name": row.model_name,
                "algorithm": row.algorithm,
                "dataset_name": row.dataset_name,
                "dataset_rows": row.dataset_rows,
                "feature_count": row.feature_count,
                "class_count": len(row.class_labels or []),
                "accuracy": row.accuracy,
                "precision": row.precision_score,
                "recall": row.recall_score,
                "f1_score": row.f1_score,
                "macro_f1": macro_f1,
                "weighted_f1": row.f1_score,
                "false_positive_rate": row.false_positive_rate,
                "test_support_total": test_support_total,
                "is_active": bool(row.is_active),
                "status": "completed",
                "created_at": row.created_at.isoformat(),
            }
        )
    return {"total": total, "count": len(items), "items": items}


@router.post("/prepare", status_code=status.HTTP_201_CREATED)
def prepare_dataset_endpoint(
    payload: PrepareDatasetRequest,
    _current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    """Validate, clean, deduplicate, and combine CSV datasets into backend/dataset/prepared."""
    settings = get_settings()
    dataset_root = settings.resolved_dataset_dir
    target_paths = _resolve_training_files(
        dataset_root=dataset_root,
        dataset_filename=payload.dataset_filename,
        dataset_filenames=payload.dataset_filenames,
    )
    # Exclude already-prepared CSVs when 'all' is used.
    prepared_dir = (dataset_root / "prepared").resolve()
    raw_paths = [p for p in target_paths if not p.is_relative_to(prepared_dir)]
    if not raw_paths:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No raw CSV datasets found outside prepared/.",
        )

    out_name = Path(payload.output_filename).name
    if out_name != payload.output_filename.strip() or not out_name.lower().endswith(".csv"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="output_filename must be a valid .csv filename.",
        )

    try:
        return prepare_cicids_dataset(
            csv_paths=raw_paths,
            output_dir=prepared_dir,
            output_filename=out_name,
            target_column=payload.target_column,
            chunk_size=payload.chunk_size,
            deduplicate=payload.deduplicate,
        )
    except PreparationInProgressError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    except (ValueError, FileNotFoundError) as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.get("/prepare/report")
def get_preparation_report(
    _current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    """Return the latest dataset preparation report if generated."""
    import json

    settings = get_settings()
    report_path = settings.resolved_dataset_dir / "prepared" / "preparation_report.json"
    if not report_path.is_file():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No dataset preparation report found yet. Run POST /api/ml/prepare first.",
        )
    return json.loads(report_path.read_text(encoding="utf-8"))


@router.post("/datasets/analyze")
async def analyze_dataset_compatibility_endpoint(
    file: UploadFile = File(...),
    run_sample_ml: bool = Query(default=False),
    save_dataset: bool = Query(default=False),
    confirm_overwrite: bool = Query(default=False),
    _current_user: User = Depends(require_ingestion_role),
) -> dict[str, Any]:
    """Inspect an uploaded dataset or telemetry file for schema/model compatibility without DB mutation."""
    settings = get_settings()
    max_bytes = int(settings.max_upload_size_mb) * 1024 * 1024
    raw_bytes = await file.read(max_bytes + 1)
    if len(raw_bytes) > max_bytes:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"Uploaded file exceeds maximum allowed size ({settings.max_upload_size_mb} MB).",
        )

    try:
        report = analyze_uploaded_dataset(
            filename=file.filename,
            raw_bytes=raw_bytes,
            run_sample_ml=run_sample_ml,
        )
    except CompatibilityValidationError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc

    if save_dataset:
        safe_name = sanitize_upload_filename(file.filename)
        if Path(safe_name).suffix.lower() != ".csv" or report["compatibility_status"] == "Unsupported":
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Only validated .csv datasets may be saved to the dataset library.",
            )
        uploaded_dir = (settings.resolved_dataset_dir / "uploaded").resolve()
        uploaded_dir.mkdir(parents=True, exist_ok=True)
        dest_path = (uploaded_dir / safe_name).resolve()
        if not dest_path.is_relative_to(uploaded_dir):
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid dataset destination.")
        if dest_path.exists() and not confirm_overwrite:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Dataset '{safe_name}' already exists; pass confirm_overwrite=true to replace it.",
            )
        dest_path.write_bytes(raw_bytes)
        report["saved_relative_path"] = f"uploaded/{safe_name}"

    return report


@router.post("/datasets/compatibility-report/csv")
def download_compatibility_report_csv(
    report: dict[str, Any],
    _current_user: User = Depends(require_ingestion_role),
) -> Response:
    """Export a compatibility report as a formula-injection-safe CSV download."""
    csv_text = export_compatibility_report_csv(report)
    safe_stem = sanitize_upload_filename(str(report.get("file_name") or "compatibility_report")).rsplit(".", 1)[0]
    return Response(
        content=csv_text,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{safe_stem}_compatibility.csv"'},
    )


@router.get("/threats")
def list_classified_threats(
    severity: str | None = Query(default=None),
    attack_category: str | None = Query(default=None),
    search: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    _current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    """List already-classified malicious events and deduplicated threat summary counts (read-only)."""
    latest_det_subq = (
        db.query(
            DetectionResult.event_id.label("event_id"),
            func.max(DetectionResult.id).label("max_id"),
        )
        .group_by(DetectionResult.event_id)
        .subquery()
    )

    total_classified = int(db.query(func.count(latest_det_subq.c.event_id)).scalar() or 0)

    malicious_rows = (
        db.query(DetectionResult, NetworkEvent)
        .join(latest_det_subq, DetectionResult.id == latest_det_subq.c.max_id)
        .join(NetworkEvent, NetworkEvent.id == DetectionResult.event_id)
        .filter(DetectionResult.is_malicious.is_(True))
        .order_by(DetectionResult.created_at.desc(), DetectionResult.id.desc())
        .all()
    )

    malicious_event_ids = [evt.id for _, evt in malicious_rows]
    malicious_det_ids = [det.id for det, _ in malicious_rows]

    risk_by_det: dict[int, RiskAssessment] = {}
    if malicious_det_ids:
        for r in (
            db.query(RiskAssessment)
            .filter(RiskAssessment.detection_id.in_(malicious_det_ids))
            .order_by(RiskAssessment.id.desc())
            .all()
        ):
            if r.detection_id not in risk_by_det:
                risk_by_det[r.detection_id] = r

    inc_by_event: dict[int, Incident] = {}
    if malicious_event_ids:
        for inc in (
            db.query(Incident)
            .filter(Incident.event_id.in_(malicious_event_ids))
            .order_by(Incident.id.desc())
            .all()
        ):
            if inc.event_id not in inc_by_event:
                inc_by_event[inc.event_id] = inc

    inc_ids = [inc.id for inc in inc_by_event.values()]
    action_by_inc: dict[int, ResponseAction] = {}
    if inc_ids:
        for act in (
            db.query(ResponseAction)
            .filter(ResponseAction.incident_id.in_(inc_ids))
            .order_by(ResponseAction.id.desc())
            .all()
        ):
            if act.incident_id not in action_by_inc:
                action_by_inc[act.incident_id] = act

    severity_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    categories_set: set[str] = set()
    hydrated: list[dict[str, Any]] = []

    for det, evt in malicious_rows:
        risk = risk_by_det.get(det.id)
        inc = inc_by_event.get(evt.id)
        act = action_by_inc.get(inc.id) if inc else None

        sev = (
            risk.risk_level
            if risk and risk.risk_level
            else (inc.severity if inc and inc.severity else "Unassessed")
        )
        if sev in severity_counts:
            severity_counts[sev] += 1

        if det.attack_category:
            categories_set.add(det.attack_category)

        hydrated.append(
            {
                "event_id": evt.id,
                "detection_id": det.id,
                "attack_type": det.predicted_label,
                "attack_category": det.attack_category,
                "source_ip": evt.source_ip,
                "destination_ip": evt.destination_ip,
                "source_port": evt.source_port,
                "destination_port": evt.destination_port,
                "protocol": evt.protocol,
                "ml_confidence": float(det.confidence) if det.confidence is not None else None,
                "severity": sev,
                "risk_score": float(risk.risk_score) if (risk and risk.risk_score is not None) else None,
                "current_status": derive_threat_status_label(inc, act),
                "event_timestamp": evt.event_timestamp.isoformat() if evt.event_timestamp else None,
                "detected_at": det.created_at.isoformat() if det.created_at else None,
            }
        )

    sev_filter = (severity or "").strip().lower()
    cat_filter = (attack_category or "").strip().lower()
    q = (search or "").strip().lower()

    filtered = []
    for item in hydrated:
        if sev_filter and sev_filter != "all" and (item["severity"] or "").lower() != sev_filter:
            continue
        if cat_filter and cat_filter != "all" and (item["attack_category"] or "").lower() != cat_filter:
            continue
        if q:
            haystack = " ".join(
                [
                    str(item["event_id"]),
                    str(item["attack_type"] or ""),
                    str(item["attack_category"] or ""),
                    str(item["source_ip"] or ""),
                    str(item["destination_ip"] or ""),
                    str(item["protocol"] or ""),
                ]
            ).lower()
            if q not in haystack:
                continue
        filtered.append(item)

    total_filtered = len(filtered)
    page_items = filtered[offset : offset + limit]

    return {
        "summary": {
            "total_classified_events": total_classified,
            "malicious_events": len(malicious_rows),
            "critical_threats": severity_counts["Critical"],
            "high_threats": severity_counts["High"],
            "medium_threats": severity_counts["Medium"],
            "low_threats": severity_counts["Low"],
        },
        "available_categories": sorted(categories_set),
        "total": total_filtered,
        "limit": limit,
        "offset": offset,
        "items": page_items,
    }


@router.get("/threats/{event_id}")
def get_classified_threat_detail(
    event_id: int,
    db: Session = Depends(get_db),
    _current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    """Return a plain-English, 11-section explanation for a classified malicious event (read-only)."""
    event = db.get(NetworkEvent, event_id)
    if event is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Network event not found.")

    det = (
        db.query(DetectionResult)
        .filter(DetectionResult.event_id == event.id)
        .order_by(DetectionResult.id.desc())
        .first()
    )
    if det is None or not det.is_malicious:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No malicious classification found for this network event.",
        )

    inv = (
        db.query(Investigation)
        .filter(Investigation.event_id == event.id)
        .order_by(Investigation.id.desc())
        .first()
    )
    risk = (
        db.query(RiskAssessment)
        .filter(RiskAssessment.detection_id == det.id)
        .order_by(RiskAssessment.id.desc())
        .first()
    )
    inc = (
        db.query(Incident)
        .filter(Incident.event_id == event.id)
        .order_by(Incident.id.desc())
        .first()
    )
    act = (
        db.query(ResponseAction)
        .filter(ResponseAction.incident_id == inc.id)
        .order_by(ResponseAction.id.desc())
        .first()
        if inc is not None
        else None
    )

    expected_features = load_trained_bundle()["feature_columns"]
    coverage = normalize_and_derive_features(
        event.raw_features,
        expected_features,
        destination_port=event.destination_port,
    )

    return build_threat_explanation(
        event=event,
        detection=det,
        investigation=inv,
        risk_assessment=risk,
        incident=inc,
        response_action=act,
        coverage=coverage,
    )


class ManualResponseGuideRequest(BaseModel):
    """Manual 77-feature network flow payload for stateless XGBoost detection + response guide."""

    features: dict[str, Any] = Field(default_factory=dict)
    source_ip: str | None = Field(default=None, max_length=64)
    destination_ip: str | None = Field(default=None, max_length=64)
    protocol: str | None = Field(default=None, max_length=32)
    destination_port: int | None = Field(default=None, ge=0, le=65535)


@router.get("/model-features")
def get_model_feature_schema(
    _current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    """Return the exact 77 feature names expected by the active XGBoost model."""
    cols = list(load_trained_bundle()["feature_columns"])
    return {"feature_count": len(cols), "feature_columns": cols}


def _evaluate_manual_features_and_build_guide(
    *,
    raw_features: dict[str, Any],
    source_ip: str | None,
    destination_ip: str | None,
    protocol: str | None,
    destination_port: int | None,
) -> dict[str, Any]:
    """Strictly validate all 77 features, run XGBoost once, compute risk, and build guidance."""
    expected_features = list(load_trained_bundle()["feature_columns"])
    norm = normalize_and_derive_features(
        raw_features,
        expected_features,
        destination_port=destination_port,
    )
    if norm["missing_features"]:
        missing_count = len(norm["missing_features"])
        preview = ", ".join(norm["missing_features"][:12])
        more = f" (+{missing_count - 12} more)" if missing_count > 12 else ""
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail={
                "message": (
                    f"Incomplete network-flow features: {norm['populated_feature_count']} of "
                    f"{norm['total_feature_count']} required features provided. "
                    f"Missing {missing_count} feature(s): {preview}{more}."
                ),
                "populated_feature_count": norm["populated_feature_count"],
                "total_feature_count": norm["total_feature_count"],
                "missing_features": norm["missing_features"],
            },
        )

    prediction = predict_event(norm["features"])
    risk_result = RiskAssessmentAgent().run(detection=prediction, investigation={})
    return build_manual_detection_response_guide(
        prediction=prediction,
        risk_result=risk_result,
        source_ip=source_ip,
        destination_ip=destination_ip,
        protocol=protocol,
        destination_port=destination_port,
    )


@router.get("/response-guide/{event_id}")
def get_event_response_guide(
    event_id: int,
    db: Session = Depends(get_db),
    _current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    """Return plain-English Incident Response guidance for any existing event (read-only)."""
    event = db.get(NetworkEvent, event_id)
    if event is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Network event not found.")

    det = (
        db.query(DetectionResult)
        .filter(DetectionResult.event_id == event.id)
        .order_by(DetectionResult.id.desc())
        .first()
    )
    inv = (
        db.query(Investigation)
        .filter(Investigation.event_id == event.id)
        .order_by(Investigation.id.desc())
        .first()
    )
    risk = (
        db.query(RiskAssessment)
        .filter(RiskAssessment.detection_id == det.id)
        .order_by(RiskAssessment.id.desc())
        .first()
        if det is not None
        else None
    )

    expected_features = load_trained_bundle()["feature_columns"]
    coverage = normalize_and_derive_features(
        event.raw_features,
        expected_features,
        destination_port=event.destination_port,
    )

    return build_response_guide(
        event=event,
        detection=det,
        investigation=inv,
        risk_assessment=risk,
        coverage=coverage,
    )


@router.post("/response-guide/manual")
def post_manual_response_guide(
    payload: ManualResponseGuideRequest,
    _current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    """Validate 77 manual features, run XGBoost once (stateless), and return response guidance."""
    return _evaluate_manual_features_and_build_guide(
        raw_features=payload.features,
        source_ip=payload.source_ip,
        destination_ip=payload.destination_ip,
        protocol=payload.protocol,
        destination_port=payload.destination_port,
    )


@router.post("/response-guide/manual-csv")
async def post_manual_csv_response_guide(
    file: UploadFile = File(...),
    _current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    """Parse a network-flow CSV row, validate all 77 features, run XGBoost once, and return guidance."""
    filename = str(file.filename or "")
    if not filename.lower().endswith(".csv"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Only .csv files are supported for manual flow classification.",
        )
    raw_bytes = await file.read()
    if not raw_bytes or len(raw_bytes) > 2 * 1024 * 1024:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="CSV file must be non-empty and under 2 MB.",
        )
    try:
        df = pd.read_csv(io.BytesIO(raw_bytes), nrows=5, low_memory=False)
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unable to parse CSV file ({type(exc).__name__}).",
        ) from exc

    if df.empty:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded CSV contains no data rows.",
        )

    df.columns = [str(c).strip() for c in df.columns]
    row = df.iloc[0].to_dict()
    lowered = {str(k).strip().lower(): v for k, v in row.items()}

    def _pick_meta(*keys: str) -> str | None:
        for k in keys:
            v = lowered.get(k)
            if v is not None and str(v).strip() and str(v).strip().lower() != "nan":
                return str(v).strip()
        return None

    src_ip = _pick_meta("source_ip", "source ip", "src_ip", "src ip")
    dst_ip = _pick_meta("destination_ip", "destination ip", "dst_ip", "dst ip", "dest_ip")
    proto = _pick_meta("protocol", "proto")
    port_raw = _pick_meta("destination_port", "destination port", "dst_port", "dst port", "dport")
    dst_port: int | None = None
    if port_raw is not None:
        try:
            p = int(float(port_raw))
            if 0 <= p <= 65535:
                dst_port = p
        except (TypeError, ValueError):
            dst_port = None

    return _evaluate_manual_features_and_build_guide(
        raw_features=row,
        source_ip=src_ip,
        destination_ip=dst_ip,
        protocol=proto,
        destination_port=dst_port,
    )


class AnalyzeTextRequest(BaseModel):
    """Free-text incident description for the separate NLP text classifier."""

    description: str = Field(default="", max_length=5000)


@router.post("/analyze-text")
def analyze_incident_text(
    payload: AnalyzeTextRequest,
    _current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    """Classify a free-text incident description using the separate TF-IDF + LogisticRegression NLP model."""
    return analyze_incident_description(payload.description)


@router.get("/nlp-evaluation")
def get_nlp_model_evaluation(
    _current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    """Return held-out evaluation metrics and limitations for the separate NLP text classifier."""
    bundle = load_nlp_bundle()
    return bundle["evaluation"]
