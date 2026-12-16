"""Incident reports and analyst feedback API router."""

import json
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from database.connection import get_db
from database.models import Feedback, Incident, User
from services.auth_service import get_current_user

router = APIRouter(prefix="/api/reports", tags=["Reports"])
feedback_router = APIRouter(prefix="/api/feedback", tags=["Feedback"])


class FeedbackRequest(BaseModel):
    """Analyst feedback submission for an incident."""

    incident_id: int
    verdict: Literal["true_positive", "false_positive", "needs_review"]
    corrected_label: str | None = Field(default=None, max_length=64)
    notes: str | None = Field(default=None, max_length=2000)


def _normalize_optional_text(value: str | None) -> str | None:
    """Trim optional string inputs and convert blank strings to None."""
    if value is None:
        return None
    stripped = value.strip()
    return stripped if stripped else None


def _serialize_feedback(fb: Feedback) -> dict[str, Any]:
    """Serialize a Feedback ORM row with authenticated submitter metadata."""
    return {
        "id": fb.id,
        "incident_id": fb.incident_id,
        "user_id": fb.user_id,
        "submitted_by": fb.user.username if fb.user else None,
        "submitted_by_role": fb.user.role if fb.user else None,
        "verdict": fb.verdict,
        "corrected_label": fb.corrected_label,
        "notes": fb.notes,
        "created_at": fb.created_at.isoformat(),
    }


def _build_complete_report(inc: Incident) -> dict[str, Any]:
    """Build a synchronized report payload combining report_json with live lifecycle, response, and approval history."""
    base_report = dict(inc.report_json) if isinstance(inc.report_json, dict) else {}

    if "event_context" not in base_report and inc.event is not None:
        base_report["event_context"] = {
            "source_type": inc.event.source_type,
            "source_ip": inc.event.source_ip,
            "destination_ip": inc.event.destination_ip,
            "source_port": inc.event.source_port,
            "destination_port": inc.event.destination_port,
            "protocol": inc.event.protocol,
        }

    if "detection" not in base_report and inc.event and inc.event.detection_results:
        det = inc.event.detection_results[-1]
        base_report["detection"] = {
            "model_name": det.model_name,
            "predicted_label": det.predicted_label,
            "attack_category": det.attack_category,
            "confidence": det.confidence,
            "inference_time_ms": det.inference_time_ms,
        }

    if "investigation" not in base_report and inc.investigation is not None:
        inv = inc.investigation
        inv_ev = inv.evidence if isinstance(inv.evidence, dict) else {}
        base_report["investigation"] = {
            "repeated_pattern_count": inv.repeated_pattern_count,
            "observed_network_evidence": inv_ev.get("observed_network_evidence"),
            "historical_event_patterns": inv_ev.get("historical_event_patterns"),
            "inferred_findings": inv_ev.get("inferred_findings"),
            "suggested_mitre_mappings": inv_ev.get("suggested_mitre_mappings"),
            "mitre_tactics": inv.mitre_tactics,
            "mitre_techniques": inv.mitre_techniques,
            "unavailable_data": inv.unavailable_data,
            "summary": inv.summary,
            "llm_used": inv.llm_used,
        }

    if "risk_assessment" not in base_report and inc.risk_assessment is not None:
        base_report["risk_assessment"] = {
            "risk_score": inc.risk_assessment.risk_score,
            "risk_level": inc.risk_assessment.risk_level,
            "score_breakdown": inc.risk_assessment.score_breakdown,
            "explanation": inc.risk_assessment.explanation,
        }

    if "risk_level_rationale" not in base_report and inc.risk_assessment is not None:
        base_report["risk_level_rationale"] = inc.risk_assessment.explanation

    response_actions = [
        {
            "id": act.id,
            "action_type": act.action_type,
            "target_ip": act.target_ip,
            "policy_allowed": act.policy_allowed,
            "policy_reason": act.policy_reason,
            "simulation_mode": act.simulation_mode,
            "requires_approval": act.requires_approval,
            "approval_status": act.approval_status,
            "execution_status": act.execution_status,
            "approved_by_username": act.approved_by.username if act.approved_by else None,
            "approved_by_role": act.approved_by.role if act.approved_by else None,
            "approved_at": act.approved_at.isoformat() if act.approved_at else None,
            "executed_at": act.executed_at.isoformat() if act.executed_at else None,
            "details": act.details,
            "created_at": act.created_at.isoformat(),
        }
        for act in inc.response_actions
    ]
    approval_history = [
        {
            "id": entry.id,
            "response_action_id": entry.response_action_id,
            "actor_username": entry.actor_username,
            "actor_role": entry.actor_role,
            "decision": entry.decision,
            "previous_incident_status": entry.previous_incident_status,
            "new_incident_status": entry.new_incident_status,
            "policy_allowed": entry.policy_allowed,
            "policy_reason": entry.policy_reason,
            "simulation_mode": entry.simulation_mode,
            "reason": entry.reason,
            "created_at": entry.created_at.isoformat(),
        }
        for entry in inc.approval_audit_logs
    ]

    latest_action = response_actions[-1] if response_actions else base_report.get("response")
    base_report["incident_uid"] = inc.incident_uid
    base_report["lifecycle_status"] = inc.status
    base_report["response"] = latest_action
    base_report["response_actions"] = response_actions
    base_report["approval_history"] = approval_history
    base_report["containment_status"] = {
        "is_actual_containment": False,
        "simulation_mode": True,
        "incident_status": inc.status,
        "note": (
            "All response actions operate in simulation mode only; "
            "no live host firewall rules or network controls were modified."
        ),
    }
    return base_report


@router.get("")
def list_reports(
    limit: int = Query(default=50, ge=1, le=500),
    db: Session = Depends(get_db),
    _current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    """List explainable incident reports."""
    rows = (
        db.query(Incident)
        .order_by(Incident.created_at.desc(), Incident.id.desc())
        .limit(limit)
        .all()
    )
    return {
        "count": len(rows),
        "items": [
            {
                "id": inc.id,
                "incident_uid": inc.incident_uid,
                "title": inc.title,
                "attack_category": inc.attack_category,
                "severity": inc.severity,
                "status": inc.status,
                "summary": inc.summary,
                "created_at": inc.created_at.isoformat(),
            }
            for inc in rows
        ],
    }


@router.get("/{report_id}")
def get_report_detail(
    report_id: int,
    db: Session = Depends(get_db),
    _current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    """Return full explainable report, live approval history, and analyst feedback for an incident."""
    inc = db.get(Incident, report_id)
    if inc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found.")

    synchronized_report = _build_complete_report(inc)
    feedback_items = [
        _serialize_feedback(fb)
        for fb in sorted(inc.feedback_entries, key=lambda x: (x.created_at, x.id), reverse=True)
    ]

    return {
        "id": inc.id,
        "incident_uid": inc.incident_uid,
        "title": inc.title,
        "severity": inc.severity,
        "status": inc.status,
        "is_actual_containment": False,
        "summary": inc.summary,
        "report": synchronized_report,
        "approval_history": synchronized_report["approval_history"],
        "feedback": feedback_items,
        "created_at": inc.created_at.isoformat(),
    }


@router.get("/{report_id}/export")
def export_report_json(
    report_id: int,
    db: Session = Depends(get_db),
    _current_user: User = Depends(get_current_user),
) -> Response:
    """Download a synchronized explainable incident report as a formatted JSON document."""
    inc = db.get(Incident, report_id)
    if inc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found.")

    synchronized_report = _build_complete_report(inc)
    export_payload = {
        "id": inc.id,
        "incident_uid": inc.incident_uid,
        "title": inc.title,
        "severity": inc.severity,
        "status": inc.status,
        "is_actual_containment": False,
        "summary": inc.summary,
        "created_at": inc.created_at.isoformat(),
        "report": synchronized_report,
        "feedback": [
            _serialize_feedback(fb)
            for fb in sorted(inc.feedback_entries, key=lambda x: (x.created_at, x.id), reverse=True)
        ],
    }
    safe_uid = "".join(c if c.isalnum() or c in ("-", "_") else "_" for c in inc.incident_uid)
    return Response(
        content=json.dumps(export_payload, indent=2),
        media_type="application/json",
        headers={
            "Content-Disposition": f'attachment; filename="incident_report_{safe_uid}.json"',
        },
    )


@feedback_router.get("")
def list_feedback(
    incident_id: int | None = Query(default=None, ge=1),
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
    _current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    """List recorded analyst feedback entries, optionally filtered by incident_id."""
    query = db.query(Feedback)
    if incident_id is not None:
        query = query.filter(Feedback.incident_id == incident_id)
    rows = query.order_by(Feedback.created_at.desc(), Feedback.id.desc()).limit(limit).all()
    items = []
    for fb in rows:
        item = _serialize_feedback(fb)
        item["incident_uid"] = fb.incident.incident_uid if fb.incident else None
        items.append(item)
    return {"count": len(items), "items": items}


@feedback_router.post("", status_code=status.HTTP_201_CREATED)
def submit_feedback(
    payload: FeedbackRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    """Store authenticated analyst feedback for offline evaluation without auto-retraining."""
    inc = db.get(Incident, payload.incident_id)
    if inc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found.")

    normalized_label = _normalize_optional_text(payload.corrected_label)
    normalized_notes = _normalize_optional_text(payload.notes)

    duplicate = (
        db.query(Feedback)
        .filter(
            Feedback.incident_id == inc.id,
            Feedback.user_id == current_user.id,
            Feedback.verdict == payload.verdict,
            Feedback.corrected_label == normalized_label,
            Feedback.notes == normalized_notes,
        )
        .first()
    )
    if duplicate is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Identical feedback has already been submitted by this analyst for this incident.",
        )

    row = Feedback(
        incident_id=inc.id,
        user_id=current_user.id,
        verdict=payload.verdict,
        corrected_label=normalized_label,
        notes=normalized_notes,
    )
    db.add(row)
    db.commit()
    db.refresh(row)

    return {
        **_serialize_feedback(row),
        "retraining_triggered": False,
        "persistence_note": "Feedback stored for offline evaluation only; active ML model weights were not modified.",
    }
