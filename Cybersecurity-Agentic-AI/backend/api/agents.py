"""LangGraph multi-agent execution, status, and log inspection API router."""

import threading
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import func
from sqlalchemy.orm import Session

from api.dashboard import AGENT_NAMES
from database.connection import get_db
from database.models import (
    AgentExecutionLog,
    DetectionResult,
    Incident,
    NetworkEvent,
    RiskAssessment,
    User,
)
from orchestrator.workflow import execute_and_persist_workflow, execute_workflow_for_existing_event
from security.sanitizer import sanitize_exception
from services.auth_service import get_current_user
from services.event_persistence import require_ingestion_role

router = APIRouter(prefix="/api/agents", tags=["Multi-Agent Orchestrator"])
_batch_claim_lock = threading.Lock()


class BatchProcessRequest(BaseModel):
    """Controlled batch processing request for previously ingested unprocessed events."""

    batch_size: int = Field(default=50, ge=1, le=50)
    approved: bool = False


def _require_admin_for_preapproval(approved: bool, current_user: User) -> None:
    """Enforce admin role when a workflow request sets approved=True."""
    if approved and (current_user.role or "").strip().lower() != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrator role is required to pre-approve workflow response actions.",
        )


class RunAgentsRequest(BaseModel):
    """Execute the 6-agent LangGraph pipeline on an event payload or stored event_id."""

    event_id: int | None = None
    raw_event: dict[str, Any] | None = None
    source_type: str = Field(default="api", max_length=32)
    approved: bool = False


@router.post("/run")
def run_agent_workflow(
    payload: RunAgentsRequest,
    db: Session = Depends(get_db),
    _current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    """Run the LangGraph 6-agent workflow and persist all findings/logs."""
    _require_admin_for_preapproval(payload.approved, _current_user)
    require_ingestion_role(_current_user)
    if payload.raw_event is not None:
        event_input = dict(payload.raw_event)
    elif payload.event_id is not None:
        existing = db.get(NetworkEvent, payload.event_id)
        if existing is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Network event not found.")
        event_input = {
            "source_type": existing.source_type,
            "source_ip": existing.source_ip,
            "destination_ip": existing.destination_ip,
            "source_port": existing.source_port,
            "destination_port": existing.destination_port,
            "protocol": existing.protocol,
            "label_provenance": existing.label_provenance,
            "raw_features": existing.raw_features,
            "raw_payload": existing.raw_payload,
            "event_uid": f"{existing.event_uid}-recheck-{existing.id}",
        }
    else:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Provide either 'raw_event' or 'event_id'.",
        )

    try:
        result = execute_and_persist_workflow(
            raw_event=event_input,
            db=db,
            source_type=payload.source_type,
            approved=payload.approved,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        ) from exc
    return result


@router.post("/process-batch")
def process_unprocessed_events_batch(
    payload: BatchProcessRequest,
    db: Session = Depends(get_db),
    _current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    """Safely process a bounded batch of previously ingested, unprocessed network events."""
    _require_admin_for_preapproval(payload.approved, _current_user)
    with _batch_claim_lock:
        eligible_filter = (
            NetworkEvent.status == "ingested",
            ~NetworkEvent.detection_results.any(),
        )
        total_eligible = int(
            db.query(func.count(NetworkEvent.id)).filter(*eligible_filter).scalar() or 0
        )

        candidates = (
            db.query(NetworkEvent)
            .filter(NetworkEvent.status == "ingested")
            .order_by(NetworkEvent.created_at.asc(), NetworkEvent.id.asc())
            .limit(payload.batch_size)
            .all()
        )

        claimed_ids: list[int] = []
        skipped_count = 0
        for candidate in candidates:
            has_detection = (
                db.query(DetectionResult.id)
                .filter(DetectionResult.event_id == candidate.id)
                .first()
                is not None
            )
            if has_detection:
                skipped_count += 1
                continue

            updated_rows = (
                db.query(NetworkEvent)
                .filter(NetworkEvent.id == candidate.id, NetworkEvent.status == "ingested")
                .update({"status": "processing"}, synchronize_session=False)
            )
            if updated_rows == 1:
                claimed_ids.append(candidate.id)
            else:
                skipped_count += 1

        db.commit()

    processed_count = 0
    failed_count = 0
    results: list[dict[str, Any]] = []

    for event_id in claimed_ids:
        event_row = db.get(NetworkEvent, event_id)
        if event_row is None:
            skipped_count += 1
            continue

        # Double-check detection absence before running workflow to guarantee no duplicates.
        existing_det = (
            db.query(DetectionResult.id)
            .filter(DetectionResult.event_id == event_row.id)
            .first()
        )
        if existing_det is not None:
            event_row.status = "processed"
            db.commit()
            skipped_count += 1
            continue

        try:
            wf_res = execute_workflow_for_existing_event(
                event_row=event_row,
                db=db,
                approved=payload.approved,
            )
            det = wf_res.get("detection") or {}
            wf_error = wf_res.get("error")
            if wf_res.get("status") == "failed" or wf_error:
                failed_count += 1
            else:
                processed_count += 1

            results.append(
                {
                    "event_id": event_row.id,
                    "event_uid": event_row.event_uid,
                    "status": "failed" if (wf_res.get("status") == "failed" or wf_error) else "processed",
                    "predicted_label": det.get("predicted_label"),
                    "is_malicious": det.get("is_malicious"),
                    "incident_id": wf_res.get("incident_id"),
                    "failed_agent": wf_res.get("failed_agent"),
                    "error": wf_error,
                }
            )
        except Exception as exc:
            db.rollback()
            safe_err = sanitize_exception(exc)
            failed_row = db.get(NetworkEvent, event_id)
            if failed_row is not None:
                failed_row.status = "failed"
                db.commit()
            failed_count += 1
            results.append(
                {
                    "event_id": event_id,
                    "event_uid": event_row.event_uid,
                    "status": "failed",
                    "predicted_label": None,
                    "is_malicious": None,
                    "incident_id": None,
                    "failed_agent": None,
                    "error": safe_err,
                }
            )

    remaining_unprocessed = int(
        db.query(func.count(NetworkEvent.id))
        .filter(NetworkEvent.status == "ingested", ~NetworkEvent.detection_results.any())
        .scalar()
        or 0
    )

    return {
        "total_eligible": total_eligible,
        "requested_batch_size": payload.batch_size,
        "attempted": len(claimed_ids),
        "processed": processed_count,
        "failed": failed_count,
        "skipped": skipped_count,
        "remaining_unprocessed": remaining_unprocessed,
        "results": results,
    }


@router.get("/status")
def get_agents_status(
    db: Session = Depends(get_db),
    _current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    """Return execution summary for all six autonomous cybersecurity agents."""
    statuses = []
    for agent_name in AGENT_NAMES:
        latest = (
            db.query(AgentExecutionLog)
            .filter(AgentExecutionLog.agent_name == agent_name)
            .order_by(AgentExecutionLog.created_at.desc(), AgentExecutionLog.id.desc())
            .first()
        )
        total_runs = (
            db.query(func.count(AgentExecutionLog.id))
            .filter(AgentExecutionLog.agent_name == agent_name)
            .scalar()
            or 0
        )
        avg_duration = (
            db.query(func.avg(AgentExecutionLog.duration_ms))
            .filter(AgentExecutionLog.agent_name == agent_name)
            .scalar()
        )
        statuses.append(
            {
                "agent_name": agent_name,
                "status": latest.status if latest else "idle",
                "last_executed_at": latest.created_at.isoformat() if latest else None,
                "events_processed": int(total_runs),
                "avg_duration_ms": round(float(avg_duration), 3) if avg_duration is not None else 0.0,
                "last_output": latest.output_summary if latest else None,
                "last_error": latest.error_message if latest else None,
            }
        )
    return {"agents": statuses}


_HUMAN_AGENT_META: dict[str, tuple[str, str]] = {
    "MonitoringAgent": (
        "Monitoring Agent",
        "Checks incoming network activity and collects information about suspicious connections.",
    ),
    "DetectionAgent": (
        "Detection Agent",
        "Examines the available network information and uses the machine-learning model to identify whether the traffic may represent a cyberattack.",
    ),
    "InvestigationAgent": (
        "Investigation Agent",
        "Examines the detected event, checks available historical information, and identifies relevant evidence and missing information.",
    ),
    "RiskAgent": (
        "Risk Assessment Agent",
        "Evaluates the possible seriousness of the detected attack using the model confidence, attack severity, and available historical evidence.",
    ),
    "ResponseAgent": (
        "Response Agent",
        "Recommends suitable actions to handle the detected security threat.",
    ),
    "ReportingAgent": (
        "Reporting Agent",
        "Organizes the incident findings, risk assessment, and recommended response into a clear report.",
    ),
}

_FRIENDLY_ACTION_LABELS: dict[str, str] = {
    "simulate_block_ip": "Simulated IP Block Recommendation",
    "notify_admin": "Administrator Escalation Alert",
    "alert": "Security Audit Alert",
    "monitor": "Passive Traffic Monitoring",
}


def _format_human_agent_log(
    row: AgentExecutionLog,
    incident_uid: str | None,
) -> dict[str, Any]:
    """Build a plain-English summary of an agent execution log without raw JSON or debug internals."""
    display_name, purpose = _HUMAN_AGENT_META.get(
        row.agent_name,
        (row.agent_name, "Performs a step in the security analysis workflow."),
    )
    raw_status = str(row.status or "pending").strip().lower()
    if raw_status == "completed":
        exec_status = "Completed"
    elif raw_status == "failed":
        exec_status = "Failed"
    else:
        exec_status = "Pending"

    inp = row.input_summary if isinstance(row.input_summary, dict) else {}
    out = row.output_summary if isinstance(row.output_summary, dict) else {}

    if exec_status == "Failed":
        return {
            "display_name": display_name,
            "purpose": purpose,
            "what_it_did": f"The {display_name} started processing this event.",
            "finding": "Execution stopped before a finding could be completed.",
            "result": "The step failed during processing. Review input formatting or system connectivity.",
            "execution_status": "Failed",
            "incident_uid": incident_uid,
        }

    if exec_status == "Pending":
        return {
            "display_name": display_name,
            "purpose": purpose,
            "what_it_did": f"The {display_name} is waiting to complete its task.",
            "finding": "Information not available.",
            "result": "Pending completion.",
            "execution_status": "Pending",
            "incident_uid": incident_uid,
        }

    if row.agent_name == "MonitoringAgent":
        src = out.get("source_ip")
        dst = out.get("destination_ip")
        src_type = inp.get("source_type")
        what_it_did = (
            f"The agent checked and normalized incoming network telemetry ({src_type})."
            if src_type
            else "The agent checked and normalized incoming network telemetry."
        )
        finding = (
            f"Collected connection details from {src} to {dst}."
            if src and dst
            else "Information not available."
        )
        result = "The event was validated and passed to the Detection Agent for analysis."
    elif row.agent_name == "DetectionAgent":
        label = out.get("predicted_label")
        is_mal = out.get("is_malicious")
        conf = out.get("confidence")
        conf_str = f" with {float(conf) * 100:.1f}% confidence" if conf is not None else ""
        what_it_did = "The agent examined the available network information using the trained machine-learning model."
        if label is not None and is_mal is True:
            finding = f"The model predicted a possible {label} attack{conf_str} (automated prediction, not yet verified)."
            result = "The event was flagged as potentially malicious and forwarded for further investigation."
        elif label is not None and is_mal is False:
            finding = f"The model predicted normal (benign) network traffic{conf_str}."
            result = "No malicious prediction was made; normal traffic did not require full incident escalation."
        else:
            finding = "Information not available."
            result = "Detection analysis completed."
    elif row.agent_name == "InvestigationAgent":
        src = inp.get("source_ip")
        cat = inp.get("attack_category")
        rep_cnt = out.get("repeated_pattern_count")
        what_it_did = (
            f"The agent reviewed available details and prior activity for source {src}."
            if src
            else "The agent reviewed available event details and historical context."
        )
        if rep_cnt is not None and cat:
            finding = f"Found {rep_cnt} recorded event(s) from this source for the predicted {cat} category, while noting any unavailable packet or host data."
        elif rep_cnt is not None:
            finding = f"Found {rep_cnt} recorded event(s) associated with this source address."
        else:
            finding = "Information not available."
        result = "Investigation evidence was organized and forwarded to the Risk Assessment Agent."
    elif row.agent_name == "RiskAgent":
        score = out.get("risk_score")
        level = out.get("risk_level")
        cat = inp.get("attack_category")
        what_it_did = "The agent evaluated the potential seriousness of the event using model confidence, attack category, and historical patterns."
        if level and score is not None:
            finding = f"Assigned a {level} risk level (score {score} out of 100){f' for {cat}' if cat else ''}."
        elif level:
            finding = f"Assigned a {level} risk level."
        else:
            finding = "Information not available."
        result = "The risk assessment was passed to the Response Agent to guide recommended actions."
    elif row.agent_name == "ResponseAgent":
        raw_action = out.get("action_type")
        friendly_action = _FRIENDLY_ACTION_LABELS.get(str(raw_action or "").lower(), raw_action or "Security Review")
        app_status = out.get("approval_status")
        what_it_did = "The agent checked security policies and selected an appropriate response recommendation."
        finding = f"Recommended '{friendly_action}'{f' (current review status: {app_status})' if app_status else ''}."
        result = "The recommendation was recorded in simulation mode only; no live firewall changes were made."
    elif row.agent_name == "ReportingAgent":
        what_it_did = "The agent gathered the detection, investigation, risk score, and response recommendation into a single incident summary."
        finding = "Compiled a complete human-readable security report for review."
        result = (
            f"Incident {incident_uid} report was saved."
            if incident_uid
            else "The incident report was saved."
        )
    else:
        what_it_did = f"The {display_name} processed the assigned workflow step."
        finding = "Information not available."
        result = "Step completed."

    return {
        "display_name": display_name,
        "purpose": purpose,
        "what_it_did": what_it_did,
        "finding": finding,
        "result": result,
        "execution_status": exec_status,
        "incident_uid": incident_uid,
    }


@router.get("/logs")
def get_agent_logs(
    agent_name: str | None = None,
    workflow_run_id: str | None = None,
    limit: int = Query(default=50, ge=1, le=500),
    db: Session = Depends(get_db),
    _current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    """Retrieve granular per-agent execution logs."""
    query = db.query(AgentExecutionLog)
    if agent_name:
        query = query.filter(AgentExecutionLog.agent_name == agent_name)
    if workflow_run_id:
        query = query.filter(AgentExecutionLog.workflow_run_id == workflow_run_id)

    rows = (
        query.order_by(AgentExecutionLog.created_at.desc(), AgentExecutionLog.id.desc())
        .limit(limit)
        .all()
    )
    event_ids = {row.event_id for row in rows if row.event_id is not None}
    incident_by_event: dict[int, str] = {}
    if event_ids:
        inc_rows = (
            db.query(Incident.event_id, Incident.incident_uid)
            .filter(Incident.event_id.in_(event_ids))
            .all()
        )
        for ev_id, inc_uid in inc_rows:
            if ev_id not in incident_by_event:
                incident_by_event[ev_id] = inc_uid

    return {
        "count": len(rows),
        "items": [
            {
                "id": row.id,
                "workflow_run_id": row.workflow_run_id,
                "event_id": row.event_id,
                "incident_uid": incident_by_event.get(row.event_id) if row.event_id is not None else None,
                "agent_name": row.agent_name,
                "status": row.status,
                "duration_ms": row.duration_ms,
                "input_summary": row.input_summary,
                "output_summary": row.output_summary,
                "error_message": row.error_message,
                "created_at": row.created_at.isoformat(),
                "human_summary": _format_human_agent_log(
                    row,
                    incident_by_event.get(row.event_id) if row.event_id is not None else None,
                ),
            }
            for row in rows
        ],
    }


_SIX_AGENT_ORDER = (
    ("MonitoringAgent", "Network Monitoring Agent"),
    ("DetectionAgent", "Threat Detection Agent"),
    ("InvestigationAgent", "Threat Investigation Agent"),
    ("RiskAgent", "Risk Assessment Agent"),
    ("ResponseAgent", "Incident Response Agent"),
    ("ReportingAgent", "Reporting and Learning Agent"),
)


@router.get("/events")
def list_processed_events_for_agents(
    classification: str | None = Query(default=None),
    search: str | None = Query(default=None),
    limit: int = Query(default=25, ge=1, le=2000),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    _current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    """List already-processed/classified network events for event-specific agent execution inspection."""
    latest_det_subq = (
        db.query(
            DetectionResult.event_id.label("event_id"),
            func.max(DetectionResult.id).label("max_id"),
        )
        .group_by(DetectionResult.event_id)
        .subquery()
    )

    rows = (
        db.query(NetworkEvent, DetectionResult)
        .outerjoin(latest_det_subq, NetworkEvent.id == latest_det_subq.c.event_id)
        .outerjoin(DetectionResult, DetectionResult.id == latest_det_subq.c.max_id)
        .filter(
            (NetworkEvent.status.in_(["processed", "failed"]))
            | (DetectionResult.id.isnot(None))
            | (NetworkEvent.agent_logs.any())
        )
        .order_by(NetworkEvent.id.desc())
        .all()
    )

    det_ids = [det.id for _, det in rows if det is not None]
    evt_ids = [evt.id for evt, _ in rows]

    risk_by_det: dict[int, RiskAssessment] = {}
    if det_ids:
        for r in (
            db.query(RiskAssessment)
            .filter(RiskAssessment.detection_id.in_(det_ids))
            .order_by(RiskAssessment.id.desc())
            .all()
        ):
            if r.detection_id not in risk_by_det:
                risk_by_det[r.detection_id] = r

    inc_by_evt: dict[int, Incident] = {}
    if evt_ids:
        for inc in (
            db.query(Incident)
            .filter(Incident.event_id.in_(evt_ids))
            .order_by(Incident.id.desc())
            .all()
        ):
            if inc.event_id not in inc_by_evt:
                inc_by_evt[inc.event_id] = inc

    cls_filter = (classification or "").strip().lower()
    q = (search or "").strip().lower()

    items: list[dict[str, Any]] = []
    for evt, det in rows:
        risk = risk_by_det.get(det.id) if det is not None else None
        inc = inc_by_evt.get(evt.id)

        if det is None:
            cls_label = "Unknown"
            attack_type = "Not Evaluated"
            is_malicious = None
            severity = "Unassessed"
        elif det.is_malicious:
            cls_label = "Malicious"
            attack_type = det.predicted_label or det.attack_category or "Malicious"
            is_malicious = True
            severity = (
                risk.risk_level
                if risk and risk.risk_level
                else (inc.severity if inc and inc.severity else "Unassessed")
            )
        else:
            cls_label = "Benign"
            attack_type = det.predicted_label or "BENIGN"
            is_malicious = False
            severity = "Low"

        if cls_filter in {"malicious", "benign"} and cls_label.lower() != cls_filter:
            continue

        def _clean_ip(raw_ip: str | None) -> str:
            txt = (raw_ip or "").strip()
            if not txt or txt.lower() in {"0.0.0.0", "::", "nan", "none", "null"}:
                return "Not Available"
            return txt

        src_ip_display = _clean_ip(evt.source_ip)
        dst_ip_display = _clean_ip(evt.destination_ip)

        if q:
            hay = f"{evt.id} {evt.event_uid} {attack_type} {cls_label} {severity} {src_ip_display} {dst_ip_display}".lower()
            if q not in hay:
                continue

        items.append(
            {
                "event_id": evt.id,
                "event_uid": evt.event_uid,
                "predicted_attack_type": attack_type,
                "is_malicious": is_malicious,
                "classification_label": cls_label,
                "source_ip": src_ip_display,
                "destination_ip": dst_ip_display,
                "severity": severity,
                "processing_status": evt.status,
            }
        )

    total = len(items)
    return {
        "total": total,
        "limit": limit,
        "offset": offset,
        "items": items[offset : offset + limit],
    }


@router.get("/events/{event_id}/execution")
def get_event_agent_execution(
    event_id: int,
    db: Session = Depends(get_db),
    _current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    """Return the event-specific six-agent execution timeline in plain English (read-only)."""
    event = db.get(NetworkEvent, event_id)
    if event is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Network event not found.")

    det = (
        db.query(DetectionResult)
        .filter(DetectionResult.event_id == event.id)
        .order_by(DetectionResult.id.desc())
        .first()
    )
    inc = (
        db.query(Incident)
        .filter(Incident.event_id == event.id)
        .order_by(Incident.id.desc())
        .first()
    )
    incident_uid = inc.incident_uid if inc else None

    latest_log = (
        db.query(AgentExecutionLog)
        .filter(AgentExecutionLog.event_id == event.id)
        .order_by(AgentExecutionLog.id.desc())
        .first()
    )
    event_logs: list[AgentExecutionLog] = []
    if latest_log is not None:
        event_logs = (
            db.query(AgentExecutionLog)
            .filter(
                AgentExecutionLog.event_id == event.id,
                AgentExecutionLog.workflow_run_id == latest_log.workflow_run_id,
            )
            .order_by(AgentExecutionLog.id.asc())
            .all()
        )

    log_by_agent: dict[str, AgentExecutionLog] = {}
    for row in event_logs:
        log_by_agent[row.agent_name] = row

    is_benign = det is not None and det.is_malicious is False
    downstream_agents = {"InvestigationAgent", "RiskAgent", "ResponseAgent", "ReportingAgent"}

    timeline: list[dict[str, Any]] = []
    upstream_failed = False

    for step_num, (agent_key, display_name) in enumerate(_SIX_AGENT_ORDER, start=1):
        row = log_by_agent.get(agent_key)
        if row is not None:
            human = _format_human_agent_log(row, incident_uid)
            raw_st = str(row.status or "").strip().lower()
            if raw_st == "completed":
                exec_status = "Executed"
            elif raw_st == "failed":
                exec_status = "Failed"
                upstream_failed = True
            else:
                exec_status = "Failed" if upstream_failed else "Skipped"

            timeline.append(
                {
                    "step": step_num,
                    "agent_name": display_name,
                    "what_it_did": human["what_it_did"],
                    "finding": human["finding"],
                    "result": human["result"],
                    "execution_status": exec_status,
                }
            )
            continue

        if is_benign and agent_key in downstream_agents:
            timeline.append(
                {
                    "step": step_num,
                    "agent_name": display_name,
                    "what_it_did": "Skipped / Bypassed",
                    "finding": "Not required for normal traffic.",
                    "result": "This event was classified as normal traffic, so the downstream agents were not required.",
                    "execution_status": "Skipped",
                }
            )
        elif upstream_failed:
            timeline.append(
                {
                    "step": step_num,
                    "agent_name": display_name,
                    "what_it_did": "Skipped because an earlier agent in the workflow failed.",
                    "finding": "Not executed.",
                    "result": "Upstream failure prevented this step from running.",
                    "execution_status": "Skipped",
                }
            )
        else:
            timeline.append(
                {
                    "step": step_num,
                    "agent_name": display_name,
                    "what_it_did": "No execution record was found for this event.",
                    "finding": "Execution details unavailable.",
                    "result": "This agent did not record an execution for the selected event.",
                    "execution_status": "Skipped",
                }
            )

    executed_count = sum(1 for item in timeline if item["execution_status"] == "Executed")
    skipped_count = sum(1 for item in timeline if item["execution_status"] == "Skipped")
    failed_count = sum(1 for item in timeline if item["execution_status"] == "Failed")

    if is_benign and executed_count == 2:
        summary_text = f"{executed_count} of 6 agents executed (Benign short-circuit: downstream agents were bypassed)."
    else:
        summary_text = f"{executed_count} of 6 agents executed" + (
            f", {failed_count} failed" if failed_count > 0 else ""
        ) + (f", {skipped_count} skipped" if skipped_count > 0 else "") + "."

    return {
        "event_id": event.id,
        "event_uid": event.event_uid,
        "predicted_attack_type": det.predicted_label if det else "Not Evaluated",
        "is_malicious": det.is_malicious if det else None,
        "classification_label": (
            "Malicious" if (det and det.is_malicious) else ("Benign" if (det and not det.is_malicious) else "Unknown")
        ),
        "processing_status": event.status,
        "executed_count": executed_count,
        "skipped_count": skipped_count,
        "failed_count": failed_count,
        "total_agents": 6,
        "execution_summary": summary_text,
        "agents": timeline,
    }
