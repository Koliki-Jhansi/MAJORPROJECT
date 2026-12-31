"""LangGraph multi-agent orchestrator connecting all six cybersecurity agents."""

from datetime import datetime, timezone
import time
from typing import Any
import uuid

from langgraph.graph import END, StateGraph
from sqlalchemy.orm import Session

from agents.detection_agent import ThreatDetectionAgent
from agents.investigation_agent import ThreatInvestigationAgent
from agents.monitoring_agent import NetworkMonitoringAgent
from agents.reporting_agent import ReportingLearningAgent
from agents.response_agent import IncidentResponseAgent
from agents.risk_agent import RiskAssessmentAgent
from database.models import (
    AgentExecutionLog,
    ApprovalAuditLog,
    DetectionResult,
    Incident,
    Investigation,
    NetworkEvent,
    ResponseAction,
    RiskAssessment,
)
from orchestrator.state import AgentWorkflowState
from security.policies import derive_incident_status
from security.sanitizer import sanitize_exception
from services.event_persistence import persist_network_event


def _timed_log(
    logs: list[dict[str, Any]],
    agent_name: str,
    status: str,
    start_ns: int,
    input_summary: dict[str, Any],
    output_summary: dict[str, Any],
    error_message: str | None = None,
) -> list[dict[str, Any]]:
    """Append an execution record for an agent step."""
    duration_ms = round((time.perf_counter_ns() - start_ns) / 1_000_000.0, 3)
    updated = list(logs)
    updated.append(
        {
            "agent_name": agent_name,
            "status": status,
            "duration_ms": duration_ms,
            "input_summary": input_summary,
            "output_summary": output_summary,
            "error_message": error_message,
        }
    )
    return updated


def is_trusted_ids_alert(event: dict[str, Any] | None) -> bool:
    """Return True only for validated Suricata/Wazuh IDS alerts with ids_alert provenance."""
    if not isinstance(event, dict):
        return False
    src_type = str(event.get("source_type") or "").strip().lower()
    prov = str(event.get("label_provenance") or "").strip().lower()
    if src_type not in {"suricata", "wazuh"} or prov != "ids_alert":
        return False
    raw_payload = event.get("raw_payload")
    if src_type == "suricata" and isinstance(raw_payload, dict) and raw_payload.get("event_type") is not None:
        return str(raw_payload.get("event_type")).strip().lower() == "alert"
    return True


def build_cybersecurity_graph(db: Session | None = None):
    """Build and compile the LangGraph StateGraph with conditional threat routing."""
    monitoring_agent = NetworkMonitoringAgent()
    detection_agent = ThreatDetectionAgent()
    investigation_agent = ThreatInvestigationAgent()
    risk_agent = RiskAssessmentAgent()
    response_agent = IncidentResponseAgent()
    reporting_agent = ReportingLearningAgent()

    def monitoring_node(state: AgentWorkflowState) -> AgentWorkflowState:
        start_ns = time.perf_counter_ns()
        logs = state.get("execution_logs", [])
        try:
            normalized = monitoring_agent.validate_and_normalize(
                state["raw_event"],
                source_type=state.get("source_type", "api"),
            )
            if state.get("preserve_existing_uid") and state["raw_event"].get("event_uid"):
                normalized["event_uid"] = str(state["raw_event"]["event_uid"])
            logs = _timed_log(
                logs,
                monitoring_agent.name,
                "completed",
                start_ns,
                {"source_type": state.get("source_type", "api")},
                {
                    "event_uid": normalized["event_uid"],
                    "source_ip": normalized["source_ip"],
                    "destination_ip": normalized["destination_ip"],
                },
            )
            return {
                "normalized_event": normalized,
                "execution_logs": logs,
                "error": None,
                "failed_agent": None,
            }
        except Exception as exc:
            safe_err = sanitize_exception(exc)
            logs = _timed_log(
                logs,
                monitoring_agent.name,
                "failed",
                start_ns,
                {"source_type": state.get("source_type", "api")},
                {},
                error_message=safe_err,
            )
            return {"execution_logs": logs, "error": safe_err, "failed_agent": monitoring_agent.name}

    def detection_node(state: AgentWorkflowState) -> AgentWorkflowState:
        start_ns = time.perf_counter_ns()
        logs = state.get("execution_logs", [])
        event = state["normalized_event"]
        try:
            result = detection_agent.run(event, model_path=state.get("model_path"))
            logs = _timed_log(
                logs,
                detection_agent.name,
                "completed",
                start_ns,
                {"event_uid": event.get("event_uid")},
                {
                    "predicted_label": result["predicted_label"],
                    "is_malicious": result["is_malicious"],
                    "confidence": result["confidence"],
                },
            )
            return {"detection_result": result, "execution_logs": logs, "error": None, "failed_agent": None}
        except Exception as exc:
            safe_err = sanitize_exception(exc)
            logs = _timed_log(
                logs,
                detection_agent.name,
                "failed",
                start_ns,
                {"event_uid": event.get("event_uid")},
                {},
                error_message=safe_err,
            )
            return {"execution_logs": logs, "error": safe_err, "failed_agent": detection_agent.name}

    def route_after_monitoring(state: AgentWorkflowState) -> str:
        return "halt" if state.get("error") else "detect"

    def route_after_detection(state: AgentWorkflowState) -> str:
        """Route malicious events, trusted IDS alerts, and uncertain/conflicting evidence to investigation."""
        if state.get("error"):
            return "halt"
        detection = state.get("detection_result") or {}
        if detection.get("is_malicious"):
            return "investigate"
        if is_trusted_ids_alert(state.get("normalized_event")):
            return "investigate"
        if detection.get("evidence_status") == "insufficient_or_conflicting":
            return "investigate"
        return "benign_end"

    def _route_on_error(next_step: str):
        def _router(state: AgentWorkflowState) -> str:
            return "halt" if state.get("error") else next_step
        return _router

    def investigation_node(state: AgentWorkflowState) -> AgentWorkflowState:
        start_ns = time.perf_counter_ns()
        logs = state.get("execution_logs", [])
        event = state["normalized_event"]
        detection = state["detection_result"]
        input_summary = {
            "source_ip": event.get("source_ip"),
            "attack_category": detection.get("attack_category"),
        }
        try:
            result = investigation_agent.run(event, detection, db=db)
            logs = _timed_log(
                logs,
                investigation_agent.name,
                "completed",
                start_ns,
                input_summary,
                {
                    "repeated_pattern_count": result["repeated_pattern_count"],
                    "mitre_tactics": result["mitre_tactics"],
                    "llm_used": result["llm_used"],
                },
            )
            return {"investigation_result": result, "execution_logs": logs, "error": None, "failed_agent": None}
        except Exception as exc:
            safe_err = sanitize_exception(exc)
            logs = _timed_log(
                logs,
                investigation_agent.name,
                "failed",
                start_ns,
                input_summary,
                {},
                error_message=safe_err,
            )
            return {"execution_logs": logs, "error": safe_err, "failed_agent": investigation_agent.name}

    def risk_node(state: AgentWorkflowState) -> AgentWorkflowState:
        start_ns = time.perf_counter_ns()
        logs = state.get("execution_logs", [])
        detection = state["detection_result"]
        investigation = state["investigation_result"]
        input_summary = {
            "confidence": detection.get("confidence"),
            "attack_category": detection.get("attack_category"),
        }
        try:
            result = risk_agent.run(detection, investigation)
            logs = _timed_log(
                logs,
                risk_agent.name,
                "completed",
                start_ns,
                input_summary,
                {"risk_score": result["risk_score"], "risk_level": result["risk_level"]},
            )
            return {"risk_result": result, "execution_logs": logs, "error": None, "failed_agent": None}
        except Exception as exc:
            safe_err = sanitize_exception(exc)
            logs = _timed_log(
                logs,
                risk_agent.name,
                "failed",
                start_ns,
                input_summary,
                {},
                error_message=safe_err,
            )
            return {"execution_logs": logs, "error": safe_err, "failed_agent": risk_agent.name}

    def response_node(state: AgentWorkflowState) -> AgentWorkflowState:
        start_ns = time.perf_counter_ns()
        logs = state.get("execution_logs", [])
        event = state["normalized_event"]
        risk = state["risk_result"]
        incident_uid = state.get("incident_uid") or f"INC-{uuid.uuid4().hex[:8].upper()}"
        input_summary = {
            "risk_level": risk.get("risk_level"),
            "target_ip": event.get("source_ip"),
            "incident_uid": incident_uid,
        }
        try:
            result = response_agent.run(
                event=event,
                risk=risk,
                incident_uid=incident_uid,
                approved=bool(state.get("approved", False)),
                detection=state.get("detection_result"),
                investigation=state.get("investigation_result"),
            )
            logs = _timed_log(
                logs,
                response_agent.name,
                "completed",
                start_ns,
                input_summary,
                {
                    "action_type": result["action_type"],
                    "approval_status": result["approval_status"],
                    "execution_status": result["execution_status"],
                },
            )
            return {
                "incident_uid": incident_uid,
                "response_result": result,
                "execution_logs": logs,
                "error": None,
                "failed_agent": None,
            }
        except Exception as exc:
            safe_err = sanitize_exception(exc)
            logs = _timed_log(
                logs,
                response_agent.name,
                "failed",
                start_ns,
                input_summary,
                {},
                error_message=safe_err,
            )
            return {
                "incident_uid": incident_uid,
                "execution_logs": logs,
                "error": safe_err,
                "failed_agent": response_agent.name,
            }

    def reporting_node(state: AgentWorkflowState) -> AgentWorkflowState:
        start_ns = time.perf_counter_ns()
        logs = state.get("execution_logs", [])
        input_summary = {"incident_uid": state.get("incident_uid")}
        try:
            result = reporting_agent.run(
                incident_uid=state["incident_uid"],
                event=state["normalized_event"],
                detection=state["detection_result"],
                investigation=state["investigation_result"],
                risk=state["risk_result"],
                response=state["response_result"],
            )
            logs = _timed_log(
                logs,
                reporting_agent.name,
                "completed",
                start_ns,
                input_summary,
                {"summary_length": len(result["summary"])},
            )
            return {"report_result": result, "execution_logs": logs, "error": None, "failed_agent": None}
        except Exception as exc:
            safe_err = sanitize_exception(exc)
            logs = _timed_log(
                logs,
                reporting_agent.name,
                "failed",
                start_ns,
                input_summary,
                {},
                error_message=safe_err,
            )
            return {"execution_logs": logs, "error": safe_err, "failed_agent": reporting_agent.name}

    graph = StateGraph(AgentWorkflowState)
    graph.add_node("monitoring", monitoring_node)
    graph.add_node("detection", detection_node)
    graph.add_node("investigation", investigation_node)
    graph.add_node("risk", risk_node)
    graph.add_node("response", response_node)
    graph.add_node("reporting", reporting_node)

    graph.set_entry_point("monitoring")
    graph.add_conditional_edges(
        "monitoring",
        route_after_monitoring,
        {"detect": "detection", "halt": END},
    )
    graph.add_conditional_edges(
        "detection",
        route_after_detection,
        {
            "investigate": "investigation",
            "benign_end": END,
            "halt": END,
        },
    )
    graph.add_conditional_edges(
        "investigation",
        _route_on_error("risk"),
        {"risk": "risk", "halt": END},
    )
    graph.add_conditional_edges(
        "risk",
        _route_on_error("response"),
        {"response": "response", "halt": END},
    )
    graph.add_conditional_edges(
        "response",
        _route_on_error("reporting"),
        {"reporting": "reporting", "halt": END},
    )
    graph.add_edge("reporting", END)

    return graph.compile()


def _persist_workflow_outputs(
    event_row: NetworkEvent,
    norm: dict[str, Any],
    final_state: AgentWorkflowState,
    run_id: str,
    db: Session,
) -> dict[str, Any]:
    """Persist detection, investigation, risk, incident, response, and agent logs for an event."""
    error_msg = final_state.get("error")
    failed_agent = final_state.get("failed_agent")

    event_row.status = "failed" if error_msg else "processed"
    db.flush()

    detection_id: int | None = None
    det = final_state.get("detection_result")
    if det:
        existing_det = (
            db.query(DetectionResult).filter(DetectionResult.event_id == event_row.id).first()
        )
        if existing_det is None:
            det_row = DetectionResult(
                event_id=event_row.id,
                model_name=det["model_name"],
                model_version=det["model_version"],
                is_malicious=det["is_malicious"],
                predicted_label=det["predicted_label"],
                attack_category=det["attack_category"],
                confidence=det["confidence"],
                class_probabilities=det["class_probabilities"],
                inference_time_ms=det["inference_time_ms"],
            )
            db.add(det_row)
            db.flush()
            detection_id = det_row.id
        else:
            detection_id = existing_det.id

    inv = final_state.get("investigation_result")
    inv_id: int | None = None
    if inv:
        inv_row = Investigation(
            event_id=event_row.id,
            detection_id=detection_id,
            source_ip=inv["source_ip"],
            destination_ip=inv["destination_ip"],
            repeated_pattern_count=inv["repeated_pattern_count"],
            evidence=inv["evidence"],
            mitre_tactics=inv["mitre_tactics"],
            mitre_techniques=inv["mitre_techniques"],
            unavailable_data=inv["unavailable_data"],
            summary=inv["summary"],
            llm_used=inv["llm_used"],
            llm_provider=inv["llm_provider"],
        )
        db.add(inv_row)
        db.flush()
        inv_id = inv_row.id

    risk = final_state.get("risk_result")
    risk_id: int | None = None
    if risk and detection_id is not None:
        risk_row = RiskAssessment(
            detection_id=detection_id,
            investigation_id=inv_id,
            risk_score=risk["risk_score"],
            risk_level=risk["risk_level"],
            score_breakdown=risk["score_breakdown"],
            explanation=risk["explanation"],
        )
        db.add(risk_row)
        db.flush()
        risk_id = risk_row.id

    incident_id: int | None = None
    incident_uid: str | None = final_state.get("incident_uid")
    resp = final_state.get("response_result")
    rep = final_state.get("report_result")

    # Create Incident & ResponseAction only when the full malicious or trusted-IDS-alert
    # workflow succeeds without errors and no prior incident exists for this event.
    existing_incident = (
        db.query(Incident).filter(Incident.event_id == event_row.id).first()
    )
    if (
        not error_msg
        and existing_incident is None
        and det
        and (
            det.get("is_malicious")
            or is_trusted_ids_alert(norm)
            or det.get("evidence_status") == "insufficient_or_conflicting"
        )
        and inv
        and risk
        and resp
        and rep
    ):
        inc_status = derive_incident_status(
            approval_status=resp["approval_status"],
            execution_status=resp["execution_status"],
            simulation_mode=bool(resp.get("simulation_mode", True)),
        )
        if det.get("is_malicious"):
            inc_title = f"{det['attack_category']} detected from {norm['source_ip']}"
        elif is_trusted_ids_alert(norm):
            inc_title = f"IDS alert ({norm['source_type']}) from {norm['source_ip']}"
        else:
            inc_title = f"Uncertain traffic requiring investigation from {norm['source_ip']}"
        inc_row = Incident(
            incident_uid=incident_uid,
            event_id=event_row.id,
            investigation_id=inv_id,
            risk_assessment_id=risk_id,
            title=inc_title,
            attack_category=det["attack_category"],
            severity=risk["risk_level"],
            status=inc_status,
            summary=rep["summary"],
            report_json=rep["report_json"],
        )
        db.add(inc_row)
        db.flush()
        incident_id = inc_row.id

        action_row = ResponseAction(
            incident_id=inc_row.id,
            action_type=resp["action_type"],
            target_ip=resp["target_ip"],
            policy_allowed=resp["policy_allowed"],
            policy_reason=resp["policy_reason"],
            simulation_mode=resp["simulation_mode"],
            requires_approval=resp["requires_approval"],
            approval_status=resp["approval_status"],
            execution_status=resp["execution_status"],
            executed_at=(
                datetime.now(timezone.utc)
                if resp["execution_status"] == "simulated"
                else None
            ),
            details=resp["details"],
        )
        db.add(action_row)
        db.flush()

        db.add(
            ApprovalAuditLog(
                incident_id=inc_row.id,
                response_action_id=action_row.id,
                actor_user_id=None,
                actor_username="system_workflow",
                actor_role="system",
                decision=resp["approval_status"],
                previous_incident_status=None,
                new_incident_status=inc_status,
                policy_allowed=bool(resp["policy_allowed"]),
                policy_reason=str(resp["policy_reason"]),
                simulation_mode=bool(resp.get("simulation_mode", True)),
                reason="Initial workflow policy evaluation and response recommendation.",
            )
        )
    elif existing_incident is not None:
        incident_id = existing_incident.id
        incident_uid = existing_incident.incident_uid

    for entry in final_state.get("execution_logs", []):
        db.add(
            AgentExecutionLog(
                workflow_run_id=run_id,
                event_id=event_row.id,
                agent_name=entry["agent_name"],
                status=entry["status"],
                duration_ms=entry["duration_ms"],
                input_summary=entry["input_summary"],
                output_summary=entry["output_summary"],
                error_message=entry.get("error_message"),
            )
        )

    db.commit()

    return {
        "workflow_run_id": run_id,
        "status": "failed" if error_msg else "completed",
        "is_duplicate": False,
        "event_id": event_row.id,
        "event_uid": event_row.event_uid,
        "detection": det,
        "investigation": inv,
        "risk_assessment": risk,
        "response_action": resp,
        "incident_id": incident_id,
        "incident_uid": incident_uid,
        "failed_agent": failed_agent,
        "error": error_msg,
        "execution_logs": final_state.get("execution_logs", []),
    }


def execute_workflow_for_existing_event(
    event_row: NetworkEvent,
    db: Session,
    model_path: str | None = None,
    approved: bool = False,
) -> dict[str, Any]:
    """Run the 6-agent LangGraph workflow in-place for an already-ingested NetworkEvent."""
    run_id = f"run-{uuid.uuid4().hex[:12]}"
    raw_event = {
        "event_uid": event_row.event_uid,
        "source_type": event_row.source_type,
        "source_ip": event_row.source_ip,
        "destination_ip": event_row.destination_ip,
        "source_port": event_row.source_port,
        "destination_port": event_row.destination_port,
        "protocol": event_row.protocol,
        "event_timestamp": event_row.event_timestamp,
        "label_provenance": event_row.label_provenance,
        "raw_features": event_row.raw_features or {},
        "raw_payload": event_row.raw_payload,
    }
    norm = {
        "event_uid": event_row.event_uid,
        "source_type": event_row.source_type,
        "source_ip": event_row.source_ip,
        "destination_ip": event_row.destination_ip,
        "source_port": event_row.source_port,
        "destination_port": event_row.destination_port,
        "protocol": event_row.protocol,
        "event_timestamp": event_row.event_timestamp,
        "label_provenance": event_row.label_provenance,
        "raw_features": event_row.raw_features or {},
        "raw_payload": event_row.raw_payload,
    }

    compiled = build_cybersecurity_graph(db=db)
    final_state: AgentWorkflowState = compiled.invoke(
        {
            "workflow_run_id": run_id,
            "source_type": event_row.source_type,
            "raw_event": raw_event,
            "model_path": model_path,
            "approved": approved,
            "preserve_existing_uid": True,
            "execution_logs": [],
        }
    )
    return _persist_workflow_outputs(event_row, norm, final_state, run_id, db)


def execute_and_persist_workflow(
    raw_event: dict[str, Any],
    db: Session,
    source_type: str = "api",
    model_path: str | None = None,
    approved: bool = False,
) -> dict[str, Any]:
    """Run the 6-agent LangGraph workflow for one event and persist all records to PostgreSQL."""
    run_id = f"run-{uuid.uuid4().hex[:12]}"
    monitoring_agent = NetworkMonitoringAgent()
    pre_normalized = monitoring_agent.validate_and_normalize(raw_event, source_type=source_type)

    # Duplicate event check via deterministic event_uid.
    existing_event = (
        db.query(NetworkEvent)
        .filter(NetworkEvent.event_uid == pre_normalized["event_uid"])
        .first()
    )
    if existing_event is not None:
        return {
            "workflow_run_id": run_id,
            "status": "duplicate",
            "is_duplicate": True,
            "event_id": existing_event.id,
            "event_uid": existing_event.event_uid,
            "message": "Duplicate event skipped; already processed.",
        }

    compiled = build_cybersecurity_graph(db=db)
    final_state: AgentWorkflowState = compiled.invoke(
        {
            "workflow_run_id": run_id,
            "source_type": source_type,
            "raw_event": raw_event,
            "model_path": model_path,
            "approved": approved,
            "preserve_existing_uid": True,
            "execution_logs": [],
        }
    )

    norm = final_state.get("normalized_event") or pre_normalized
    error_msg = final_state.get("error")

    event_row, _ = persist_network_event(
        db,
        norm,
        status_value="failed" if error_msg else "processed",
        flush=True,
    )

    return _persist_workflow_outputs(event_row, norm, final_state, run_id, db)
