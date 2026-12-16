"""Network event ingestion and monitoring API router."""

import json
import math
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile, status
from pydantic import BaseModel, Field
from sqlalchemy import func
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from agents.monitoring_agent import NetworkMonitoringAgent
from config import get_settings
from database.connection import get_db
from database.models import DetectionResult, NetworkEvent
from ml.feature_mapper import normalize_and_derive_features
from ml.predict import load_trained_bundle
from orchestrator.workflow import (
    execute_and_persist_workflow,
    execute_workflow_for_existing_event,
)
from services.auth_service import get_current_user
from services.event_persistence import (
    persist_network_event,
    require_ingestion_role,
    sanitize_json_value,
    validate_optional_identifier,
)
from services.suricata_service import parse_suricata_upload_text
from services.wazuh_service import (
    WazuhClientError,
    fetch_wazuh_alerts,
    parse_wazuh_upload_text,
)

router = APIRouter(prefix="/api/events", tags=["Network Monitoring"])


def _display_ip(value: str | None) -> str:
    """Return 'Not Available' for missing or placeholder 0.0.0.0 addresses."""
    text = (value or "").strip()
    if not text or text.lower() in {"0.0.0.0", "::", "nan", "none", "null"}:
        return "Not Available"
    return text


class EventIngestRequest(BaseModel):
    """Single network event or IDS alert payload."""

    source_type: str = Field(default="api", max_length=32)
    source_ip: str = Field(min_length=3, max_length=64)
    destination_ip: str = Field(min_length=3, max_length=64)
    source_port: int | None = Field(default=None, ge=0, le=65535)
    destination_port: int | None = Field(default=None, ge=0, le=65535)
    protocol: str = Field(default="TCP", max_length=32)
    event_timestamp: str | None = None
    sensor_id: str | None = Field(default=None, max_length=64)
    capture_session_id: str | None = Field(default=None, max_length=64)
    raw_features: dict[str, Any] = Field(default_factory=dict)
    raw_payload: dict[str, Any] | None = None
    run_workflow: bool = False


@router.post("/ingest", status_code=status.HTTP_201_CREATED)
def ingest_single_event(
    payload: EventIngestRequest,
    db: Session = Depends(get_db),
    _current_user=Depends(require_ingestion_role),
) -> dict[str, Any]:
    """Validate, deduplicate, and store a single network event (optionally running workflow)."""
    raw_dict = payload.model_dump(exclude={"run_workflow"})
    if payload.run_workflow:
        try:
            return execute_and_persist_workflow(raw_dict, db=db, source_type=payload.source_type)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=str(exc),
            ) from exc

    agent = NetworkMonitoringAgent()
    try:
        normalized = agent.validate_and_normalize(raw_dict, source_type=payload.source_type)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        ) from exc

    row, is_duplicate = persist_network_event(db, normalized, status_value="ingested")
    if is_duplicate:
        return {
            "id": row.id,
            "event_uid": row.event_uid,
            "is_duplicate": True,
            "status": row.status,
            "timestamp_is_explicit": row.timestamp_is_explicit,
            "ingested_at": row.ingested_at.isoformat(),
            "sensor_id": row.sensor_id,
            "capture_session_id": row.capture_session_id,
        }

    db.commit()
    db.refresh(row)
    return {
        "id": row.id,
        "event_uid": row.event_uid,
        "is_duplicate": False,
        "status": row.status,
        "timestamp_is_explicit": row.timestamp_is_explicit,
        "ingested_at": row.ingested_at.isoformat(),
        "sensor_id": row.sensor_id,
        "capture_session_id": row.capture_session_id,
    }


def _sanitize_json_value(value: Any) -> Any:
    """Replace non-finite floats (NaN/Inf) with None so PostgreSQL JSON accepts the payload."""
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, dict):
        return {k: _sanitize_json_value(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_sanitize_json_value(item) for item in value]
    return value


@router.post("/upload", status_code=status.HTTP_201_CREATED)
async def upload_events_file(
    file: UploadFile = File(...),
    max_rows: int = Query(default=200, ge=1, le=5000),
    run_workflow: bool = Query(default=False),
    sensor_id: str | None = Query(default=None, max_length=64),
    capture_session_id: str | None = Query(default=None, max_length=64),
    db: Session = Depends(get_db),
    _current_user=Depends(require_ingestion_role),
) -> dict[str, Any]:
    """Securely upload a CSV or Suricata EVE JSON event file for ingestion."""
    settings = get_settings()
    filename = Path(file.filename or "upload.csv").name
    ext = Path(filename).suffix.lower()
    if ext not in {".csv", ".json"}:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Only .csv and .json files are supported.",
        )

    raw_bytes = await file.read()
    max_bytes = settings.max_upload_size_mb * 1024 * 1024
    if len(raw_bytes) > max_bytes:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"Uploaded file exceeds limit of {settings.max_upload_size_mb} MB.",
        )
    if not raw_bytes:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Uploaded file is empty.")

    agent = NetworkMonitoringAgent()
    try:
        validated_sensor_id = validate_optional_identifier(sensor_id, "sensor_id")
        validated_capture_id = validate_optional_identifier(capture_session_id, "capture_session_id")
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        ) from exc

    parse_summary: dict[str, Any] = {}
    record_errors: list[dict[str, Any]] = []
    timestamp_rejected_count = 0

    try:
        if ext == ".csv":
            events = agent.ingest_csv_bytes(
                raw_bytes,
                max_rows=max_rows,
                sensor_id=validated_sensor_id,
                capture_session_id=validated_capture_id,
            )
        else:
            text_content = raw_bytes.decode("utf-8")
            parsed_report = parse_suricata_upload_text(text_content, max_records=max_rows)
            parse_summary = {
                "total_lines": parsed_report["total_lines"],
                "empty_lines_skipped": parsed_report["empty_lines_skipped"],
                "malformed_json_count": parsed_report["malformed_json_count"],
                "structurally_invalid_count": parsed_report["structurally_invalid_count"],
                "unsupported_event_type_count": parsed_report["unsupported_event_type_count"],
                "line_length_exceeded_count": parsed_report["line_length_exceeded_count"],
            }
            record_errors = list(parsed_report["errors"])
            events = []
            event_line_numbers = parsed_report.get("event_line_numbers") or list(
                range(1, len(parsed_report["events"]) + 1)
            )
            for orig_line_no, rec in zip(event_line_numbers, parsed_report["events"]):
                try:
                    events.append(
                        agent.validate_and_normalize(
                            rec,
                            source_type="suricata",
                            sensor_id=validated_sensor_id,
                            capture_session_id=validated_capture_id,
                        )
                    )
                except ValueError:
                    timestamp_rejected_count += 1
                    if len(record_errors) < 50:
                        record_errors.append(
                            {"line_number": orig_line_no, "category": "invalid_or_future_timestamp"}
                        )
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid {ext} event file: {type(exc).__name__}.",
        ) from exc
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unable to parse uploaded {ext} file ({type(exc).__name__}).",
        ) from exc

    inserted = 0
    duplicates = 0
    workflow_runs: list[dict[str, Any]] = []
    seen_uids: set[str] = set()

    try:
        for norm in events:
            norm["raw_features"] = _sanitize_json_value(norm["raw_features"])
            if norm.get("raw_payload") is not None:
                norm["raw_payload"] = _sanitize_json_value(norm["raw_payload"])

            if norm["event_uid"] in seen_uids:
                duplicates += 1
                continue

            if run_workflow:
                res = execute_and_persist_workflow(norm, db=db, source_type=norm["source_type"])
                seen_uids.add(norm["event_uid"])
                if res.get("is_duplicate"):
                    duplicates += 1
                else:
                    inserted += 1
                    workflow_runs.append(res)
                continue

            _, is_dup = persist_network_event(db, norm, status_value="ingested")
            seen_uids.add(norm["event_uid"])
            if is_dup:
                duplicates += 1
                continue
            inserted += 1

        if not run_workflow:
            db.commit()
    except SQLAlchemyError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Database error while storing uploaded events ({type(exc).__name__}).",
        ) from exc

    processed_count = sum(1 for r in workflow_runs if r.get("status") == "completed")
    failed_count = sum(1 for r in workflow_runs if r.get("status") == "failed")
    benign_count = sum(1 for r in workflow_runs if (r.get("detection") or {}).get("is_malicious") is False)
    malicious_count = sum(1 for r in workflow_runs if (r.get("detection") or {}).get("is_malicious") is True)
    incidents_created = sum(1 for r in workflow_runs if r.get("incident_id") is not None)

    return {
        "filename": filename,
        "parsed_records": len(events),
        "inserted": inserted,
        "duplicates_skipped": duplicates,
        "workflow_executed": run_workflow,
        "processed": processed_count,
        "failed": failed_count,
        "benign_count": benign_count,
        "malicious_count": malicious_count,
        "incidents_created": incidents_created,
        "workflow_runs": workflow_runs[:20],
        **parse_summary,
        "timestamp_rejected_count": timestamp_rejected_count,
        "record_errors": record_errors,
    }


@router.post("/wazuh/upload", status_code=status.HTTP_201_CREATED)
async def upload_wazuh_alerts_file(
    file: UploadFile = File(...),
    max_rows: int = Query(default=200, ge=1, le=5000),
    sensor_id: str | None = Query(default=None, max_length=64),
    capture_session_id: str | None = Query(default=None, max_length=64),
    db: Session = Depends(get_db),
    _current_user=Depends(require_ingestion_role),
) -> dict[str, Any]:
    """Ingest exported Wazuh alert JSON/NDJSON with malformed-line isolation."""
    settings = get_settings()
    filename = Path(file.filename or "alerts.json").name
    ext = Path(filename).suffix.lower()
    if ext not in {".json", ".ndjson"}:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Only .json and .ndjson files are supported for Wazuh alert upload.",
        )

    raw_bytes = await file.read()
    max_bytes = settings.max_upload_size_mb * 1024 * 1024
    if len(raw_bytes) > max_bytes:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"Uploaded file exceeds limit of {settings.max_upload_size_mb} MB.",
        )
    if not raw_bytes:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Uploaded file is empty.")

    try:
        validated_sensor_id = validate_optional_identifier(sensor_id, "sensor_id")
        validated_capture_id = validate_optional_identifier(capture_session_id, "capture_session_id")
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        ) from exc

    agent = NetworkMonitoringAgent()
    try:
        text_content = raw_bytes.decode("utf-8")
        parsed_report = parse_wazuh_upload_text(text_content, max_records=max_rows)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid Wazuh alert file ({type(exc).__name__}).",
        ) from exc

    record_errors = list(parsed_report["errors"])
    timestamp_rejected_count = 0
    events: list[dict[str, Any]] = []
    for orig_line_no, rec in zip(parsed_report["event_line_numbers"], parsed_report["events"]):
        try:
            events.append(
                agent.validate_and_normalize(
                    rec,
                    source_type="wazuh",
                    sensor_id=validated_sensor_id,
                    capture_session_id=validated_capture_id,
                )
            )
        except ValueError:
            timestamp_rejected_count += 1
            if len(record_errors) < 50:
                record_errors.append(
                    {"line_number": orig_line_no, "category": "invalid_or_future_timestamp"}
                )

    inserted = 0
    duplicates = 0
    seen_uids: set[str] = set()
    try:
        for norm in events:
            norm["raw_features"] = sanitize_json_value(norm["raw_features"])
            if norm.get("raw_payload") is not None:
                norm["raw_payload"] = sanitize_json_value(norm["raw_payload"])
            if norm["event_uid"] in seen_uids:
                duplicates += 1
                continue
            _, is_dup = persist_network_event(db, norm, status_value="ingested")
            seen_uids.add(norm["event_uid"])
            if is_dup:
                duplicates += 1
            else:
                inserted += 1
        db.commit()
    except SQLAlchemyError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Database error while storing Wazuh alerts ({type(exc).__name__}).",
        ) from exc

    return {
        "filename": filename,
        "parsed_records": len(events),
        "inserted": inserted,
        "duplicates_skipped": duplicates,
        "total_lines": parsed_report["total_lines"],
        "empty_lines_skipped": parsed_report["empty_lines_skipped"],
        "malformed_json_count": parsed_report["malformed_json_count"],
        "structurally_invalid_count": parsed_report["structurally_invalid_count"],
        "line_length_exceeded_count": parsed_report["line_length_exceeded_count"],
        "timestamp_rejected_count": timestamp_rejected_count,
        "record_errors": record_errors,
    }


@router.post("/wazuh/fetch", status_code=status.HTTP_200_OK)
def fetch_and_ingest_wazuh_alerts(
    limit: int = Query(default=50, ge=1, le=500),
    since_minutes: int = Query(default=60, ge=1, le=1440),
    sensor_id: str | None = Query(default=None, max_length=64),
    capture_session_id: str | None = Query(default=None, max_length=64),
    db: Session = Depends(get_db),
    _current_user=Depends(require_ingestion_role),
) -> dict[str, Any]:
    """Fetch bounded recent alerts from Wazuh Indexer and persist idempotently."""
    try:
        validated_sensor_id = validate_optional_identifier(sensor_id, "sensor_id")
        validated_capture_id = validate_optional_identifier(capture_session_id, "capture_session_id")
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        ) from exc

    try:
        raw_alerts = fetch_wazuh_alerts(limit=limit, since_minutes=since_minutes)
    except RuntimeError as exc:
        status_code = (
            status.HTTP_502_BAD_GATEWAY
            if isinstance(exc, WazuhClientError)
            else status.HTTP_503_SERVICE_UNAVAILABLE
        )
        raise HTTPException(status_code=status_code, detail=str(exc)) from exc

    agent = NetworkMonitoringAgent()
    inserted = 0
    duplicates = 0
    timestamp_rejected_count = 0
    seen_uids: set[str] = set()
    try:
        for rec in raw_alerts:
            try:
                norm = agent.validate_and_normalize(
                    rec,
                    source_type="wazuh",
                    sensor_id=validated_sensor_id,
                    capture_session_id=validated_capture_id,
                )
            except ValueError:
                timestamp_rejected_count += 1
                continue
            if norm["event_uid"] in seen_uids:
                duplicates += 1
                continue
            _, is_dup = persist_network_event(db, norm, status_value="ingested")
            seen_uids.add(norm["event_uid"])
            if is_dup:
                duplicates += 1
            else:
                inserted += 1
        db.commit()
    except SQLAlchemyError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Database error while storing fetched Wazuh alerts ({type(exc).__name__}).",
        ) from exc

    return {
        "fetched_records": len(raw_alerts),
        "inserted": inserted,
        "duplicates_skipped": duplicates,
        "timestamp_rejected_count": timestamp_rejected_count,
    }


@router.get("")
def list_events(
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    _current_user=Depends(get_current_user),
) -> dict[str, Any]:
    """List ingested network events ordered newest-first."""
    total = db.query(NetworkEvent).count()
    rows = (
        db.query(NetworkEvent)
        .order_by(NetworkEvent.created_at.desc(), NetworkEvent.id.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )
    event_ids = [row.id for row in rows]
    latest_det_by_event: dict[int, DetectionResult] = {}
    if event_ids:
        det_rows = (
            db.query(DetectionResult)
            .filter(DetectionResult.event_id.in_(event_ids))
            .order_by(DetectionResult.event_id.asc(), DetectionResult.id.desc())
            .all()
        )
        for d in det_rows:
            if d.event_id not in latest_det_by_event:
                latest_det_by_event[d.event_id] = d

    items = []
    for row in rows:
        det = latest_det_by_event.get(row.id)
        items.append(
            {
                "id": row.id,
                "event_uid": row.event_uid,
                "source_type": row.source_type,
                "source_ip": _display_ip(row.source_ip),
                "destination_ip": _display_ip(row.destination_ip),
                "source_port": row.source_port,
                "destination_port": row.destination_port,
                "protocol": row.protocol,
                "status": row.status,
                "predicted_label": det.predicted_label if det else None,
                "attack_category": det.attack_category if det else None,
                "is_malicious": det.is_malicious if det else None,
                "confidence": det.confidence if det else None,
                "event_timestamp": row.event_timestamp.isoformat(),
                "ingested_at": row.ingested_at.isoformat() if row.ingested_at else None,
                "timestamp_is_explicit": row.timestamp_is_explicit,
                "sensor_id": row.sensor_id,
                "capture_session_id": row.capture_session_id,
                "ground_truth_label": row.ground_truth_label,
                "label_provenance": row.label_provenance,
                "created_at": row.created_at.isoformat(),
            }
        )
    return {"total": total, "limit": limit, "offset": offset, "items": items}


@router.get("/summary")
def get_events_summary(
    db: Session = Depends(get_db),
    _current_user=Depends(get_current_user),
) -> dict[str, int]:
    """Return deduplicated ingestion and detection processing summary counts."""
    total_ingested = int(db.query(func.count(NetworkEvent.id)).scalar() or 0)
    successfully_processed = int(
        db.query(func.count(NetworkEvent.id))
        .filter(NetworkEvent.status == "processed")
        .scalar()
        or 0
    )
    failed_processing = int(
        db.query(func.count(NetworkEvent.id))
        .filter(NetworkEvent.status == "failed")
        .scalar()
        or 0
    )
    unevaluated_events = int(
        db.query(func.count(NetworkEvent.id))
        .filter(NetworkEvent.status == "ingested", ~NetworkEvent.detection_results.any())
        .scalar()
        or 0
    )

    latest_det_subq = (
        db.query(
            DetectionResult.event_id.label("event_id"),
            func.max(DetectionResult.id).label("max_id"),
        )
        .group_by(DetectionResult.event_id)
        .subquery()
    )
    benign_classifications = int(
        db.query(func.count(DetectionResult.id))
        .join(latest_det_subq, DetectionResult.id == latest_det_subq.c.max_id)
        .filter(DetectionResult.is_malicious.is_(False))
        .scalar()
        or 0
    )
    malicious_predictions = int(
        db.query(func.count(DetectionResult.id))
        .join(latest_det_subq, DetectionResult.id == latest_det_subq.c.max_id)
        .filter(DetectionResult.is_malicious.is_(True))
        .scalar()
        or 0
    )

    return {
        "total_ingested_events": total_ingested,
        "successfully_processed_events": successfully_processed,
        "benign_classifications": benign_classifications,
        "malicious_predictions": malicious_predictions,
        "unevaluated_events": unevaluated_events,
        "failed_processing_events": failed_processing,
    }


@router.post("/evaluate-unevaluated")
def evaluate_unevaluated_events(
    retry_failed: bool = Query(default=False),
    limit: int = Query(default=200, ge=1, le=2000),
    db: Session = Depends(get_db),
    _current_user=Depends(require_ingestion_role),
) -> dict[str, Any]:
    """Validate 77-feature readiness and evaluate eligible unevaluated events via XGBoost + 6-agent workflow."""
    expected_features = load_trained_bundle()["feature_columns"]
    target_statuses = ["ingested", "failed"] if retry_failed else ["ingested"]

    candidates = (
        db.query(NetworkEvent)
        .filter(
            NetworkEvent.status.in_(target_statuses),
            ~NetworkEvent.detection_results.any(),
        )
        .order_by(NetworkEvent.id.asc())
        .limit(limit)
        .all()
    )

    total_checked = len(candidates)
    successfully_evaluated = 0
    benign_predictions = 0
    malicious_predictions = 0
    still_unevaluated = 0
    failed_evaluations = 0
    unevaluated_details: list[dict[str, Any]] = []
    failed_details: list[dict[str, Any]] = []

    for row in candidates:
        existing_det = (
            db.query(DetectionResult.id)
            .filter(DetectionResult.event_id == row.id)
            .first()
        )
        if existing_det is not None:
            continue

        norm = normalize_and_derive_features(
            row.raw_features,
            expected_features,
            destination_port=row.destination_port,
        )
        if not norm["is_eligible"]:
            if row.status == "failed":
                row.status = "ingested"
                db.commit()
            still_unevaluated += 1
            unevaluated_details.append(
                {
                    "event_id": row.id,
                    "source_type": row.source_type,
                    "populated_feature_count": norm["populated_feature_count"],
                    "total_feature_count": norm["total_feature_count"],
                    "feature_coverage_percentage": norm["feature_coverage_percentage"],
                    "missing_feature_count": len(norm["missing_features"]),
                    "missing_features": norm["missing_features"],
                    "explanation": norm["explanation"],
                }
            )
            continue

        try:
            merged_features = dict(row.raw_features) if isinstance(row.raw_features, dict) else {}
            merged_features.update(norm["features"])
            row.raw_features = merged_features

            wf_result = execute_workflow_for_existing_event(row, db=db)
            detection_out = wf_result.get("detection") or {}
            wf_error = wf_result.get("error") or detection_out.get("error")

            if wf_error:
                row.status = "failed"
                db.commit()
                failed_evaluations += 1
                failed_details.append({"event_id": row.id, "error": str(wf_error)})
            else:
                successfully_evaluated += 1
                if detection_out.get("is_malicious"):
                    malicious_predictions += 1
                else:
                    benign_predictions += 1
        except Exception as exc:
            db.rollback()
            row_reload = db.get(NetworkEvent, row.id)
            if row_reload is not None:
                row_reload.status = "failed"
                db.commit()
            failed_evaluations += 1
            failed_details.append({"event_id": row.id, "error": str(exc)})

    return {
        "total_checked": total_checked,
        "successfully_evaluated": successfully_evaluated,
        "benign_predictions": benign_predictions,
        "malicious_predictions": malicious_predictions,
        "still_unevaluated": still_unevaluated,
        "failed_evaluations": failed_evaluations,
        "unevaluated_details": unevaluated_details,
        "failed_details": failed_details,
    }


@router.get("/{event_id}")
def get_event_detail(
    event_id: int,
    db: Session = Depends(get_db),
    _current_user=Depends(get_current_user),
) -> dict[str, Any]:
    """Retrieve a single network event along with its ML detection results."""
    row = db.get(NetworkEvent, event_id)
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Network event not found.")

    detections = (
        db.query(DetectionResult)
        .filter(DetectionResult.event_id == row.id)
        .order_by(DetectionResult.created_at.desc())
        .all()
    )
    expected_features = load_trained_bundle()["feature_columns"]
    eligibility = normalize_and_derive_features(
        row.raw_features,
        expected_features,
        destination_port=row.destination_port,
    )
    return {
        "id": row.id,
        "event_uid": row.event_uid,
        "source_type": row.source_type,
        "source_ip": _display_ip(row.source_ip),
        "destination_ip": _display_ip(row.destination_ip),
        "source_port": row.source_port,
        "destination_port": row.destination_port,
        "protocol": row.protocol,
        "status": row.status,
        "event_timestamp": row.event_timestamp.isoformat(),
        "ingested_at": row.ingested_at.isoformat() if row.ingested_at else None,
        "timestamp_is_explicit": row.timestamp_is_explicit,
        "sensor_id": row.sensor_id,
        "capture_session_id": row.capture_session_id,
        "ground_truth_label": row.ground_truth_label,
        "label_provenance": row.label_provenance,
        "raw_features": row.raw_features,
        "evaluation_eligibility": {
            "is_eligible": eligibility["is_eligible"],
            "populated_feature_count": eligibility["populated_feature_count"],
            "total_feature_count": eligibility["total_feature_count"],
            "feature_coverage_percentage": eligibility["feature_coverage_percentage"],
            "missing_features": eligibility["missing_features"],
            "derived_features": eligibility["derived_features"],
            "explanation": eligibility["explanation"],
        },
        "detections": [
            {
                "id": d.id,
                "model_name": d.model_name,
                "is_malicious": d.is_malicious,
                "predicted_label": d.predicted_label,
                "attack_category": d.attack_category,
                "confidence": d.confidence,
                "inference_time_ms": d.inference_time_ms,
                "created_at": d.created_at.isoformat(),
            }
            for d in detections
        ],
    }
