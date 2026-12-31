"""Multilingual, priority-aware Agentic AI cybersecurity chatbot API."""

from __future__ import annotations

import logging
import re
import time
from typing import Any
import uuid

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from database.connection import get_db
from database.models import (
    ApprovalAuditLog,
    ChatbotMessage,
    ChatbotSession,
    Incident,
    User,
)
from orchestrator.workflow import execute_and_persist_workflow
from security.sanitizer import sanitize_exception
from services.auth_service import get_current_user
from services.chatbot_extractor import extract_structured_incident
from services.chatbot_solutions import build_chatbot_solution
from services.multilingual_service import (
    detect_language,
    localize_response_summary,
    normalize_to_english,
)
from services.priority_service import assess_incident_priority

logger = logging.getLogger("cybersecurity_soc.chatbot")

router = APIRouter(prefix="/api/chatbot", tags=["Chatbot"])

_SECRET_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"), "[REDACTED_JWT]"),
    (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._\-]{12,}"), r"\1[REDACTED_TOKEN]"),
    (re.compile(r"(?i)((?:password|passwd|pwd|api_key|secret|token)\s*[:=]\s*)\S+"), r"\1[REDACTED]"),
]


def _redact_sensitive_tokens(text: str) -> str:
    """Strip accidental passwords, JWTs, or API tokens before persisting chat history."""
    redacted = text
    for pattern, repl in _SECRET_PATTERNS:
        redacted = pattern.sub(repl, redacted)
    return redacted


class ChatbotMessageRequest(BaseModel):
    """Untrusted user natural-language cybersecurity report."""

    message: str = Field(..., min_length=2, max_length=2000)
    session_id: int | None = None
    trigger_workflow: bool = True


class EscalateSessionRequest(BaseModel):
    """Optional note when escalating a chat-reported incident to administrators."""

    reason: str | None = Field(default=None, max_length=500)


def _check_session_access(session_obj: ChatbotSession, user: User) -> None:
    if session_obj.user_id != user.id and (user.role or "").lower() != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You do not have permission to access this chatbot session.",
        )


@router.post("/message")
def post_chatbot_message(
    payload: ChatbotMessageRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    """Process a multilingual security report, assess priority, recommend actions, and coordinate LangGraph."""
    t0 = time.perf_counter()
    raw_message = payload.message.strip()
    if not raw_message:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail="Message cannot be empty.")

    if payload.session_id is not None:
        session_obj = db.get(ChatbotSession, payload.session_id)
        if session_obj is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Chatbot session not found.")
        _check_session_access(session_obj, current_user)
    else:
        session_obj = ChatbotSession(
            session_uid=f"chat-{uuid.uuid4().hex[:12]}",
            user_id=current_user.id,
            title=raw_message[:80],
        )
        db.add(session_obj)
        db.flush()

    # 1. Language detection & normalization
    lang_code, lang_conf, lang_name = detect_language(raw_message)
    normalized_en, trans_uncertain, trans_method = normalize_to_english(raw_message, lang_code)

    # 2. Structured extraction (no invented IPs, assets, or severity)
    extraction = extract_structured_incident(
        original_message=raw_message,
        normalized_description=normalized_en,
        source_language=lang_code,
        source_language_name=lang_name,
        translation_uncertain=trans_uncertain,
    )

    # 3. Priority assessment (separate from confidence)
    priority_info = assess_incident_priority(extraction)
    extraction.severity = priority_info["severity"]
    extraction.urgency = priority_info["urgency"]

    # 4. Immediate solution recommendations
    solution = build_chatbot_solution(extraction, priority_info)

    # Persist user message (redacting any accidental credentials/tokens)
    stored_user_text = _redact_sensitive_tokens(raw_message)
    stored_norm_text = _redact_sensitive_tokens(normalized_en)
    user_msg = ChatbotMessage(
        session_id=session_obj.id,
        user_id=current_user.id,
        role="user",
        original_text=stored_user_text,
        detected_language=lang_code,
        normalized_text=stored_norm_text,
        translation_uncertain=trans_uncertain,
        priority=priority_info["priority"],
        confidence=extraction.confidence,
    )
    db.add(user_msg)
    db.flush()

    # 5. Coordinate with existing 6-agent LangGraph workflow ONLY for suspected security incidents
    is_support_or_benign = extraction.intent in {
        "password_recovery",
        "pin_recovery",
        "account_access_help",
        "wifi_troubleshooting",
        "internet_connectivity_help",
        "general_technical_support",
        "general_cybersecurity_question",
        "uncertain",
    } or extraction.incident_type == "Normal / Non-Threat"

    # Check if this session already has an open incident for the same attack category (prevent duplicates)
    existing_session_inc_msg = (
        db.query(ChatbotMessage)
        .filter(ChatbotMessage.session_id == session_obj.id, ChatbotMessage.incident_id.isnot(None))
        .order_by(ChatbotMessage.id.desc())
        .first()
    )
    existing_session_inc = (
        db.get(Incident, existing_session_inc_msg.incident_id)
        if existing_session_inc_msg and existing_session_inc_msg.incident_id
        else None
    )

    workflow_info: dict[str, Any] = {
        "executed": False,
        "incident_id": None,
        "incident_uid": None,
        "investigation_status": (
            "Needs Clarification (No Incident Created Yet)"
            if extraction.intent == "uncertain"
            else (
                "Not Required (Support / Troubleshooting)"
                if extraction.intent in {
                    "password_recovery", "pin_recovery", "account_access_help",
                    "wifi_troubleshooting", "internet_connectivity_help", "general_technical_support",
                }
                else "Not Required (Normal / Informational)"
            )
        ),
        "admin_escalation_status": "Not Required",
        "simulation_mode": True,
    }
    should_run_workflow = payload.trigger_workflow and not is_support_or_benign
    if should_run_workflow and existing_session_inc is not None and existing_session_inc.attack_category == extraction.suspected_attack_category:
        workflow_info = {
            "executed": False,
            "incident_id": existing_session_inc.id,
            "incident_uid": existing_session_inc.incident_uid,
            "investigation_status": f"Linked to Existing Incident ({existing_session_inc.incident_uid})",
            "admin_escalation_status": "Pending Administrator Approval (Simulation Only)",
            "simulation_mode": True,
        }
        should_run_workflow = False
    if should_run_workflow:
        try:
            wf_res = execute_and_persist_workflow(
                raw_event={
                    "source_ip": extraction.source_ip,
                    "destination_ip": None,
                    "protocol": "CHATBOT",
                    "raw_features": {},
                    "raw_payload": {
                        "flow_id": f"chatbot-{session_obj.session_uid}-{user_msg.id}",
                        "chatbot_requires_investigation": True,
                        "chatbot_session_uid": session_obj.session_uid,
                        "incident_type": extraction.incident_type,
                        "suspected_attack_category": extraction.suspected_attack_category,
                        "priority": priority_info["priority"],
                        "affected_asset": extraction.affected_asset,
                    },
                },
                db=db,
                source_type="chatbot",
            )
            inc_id = wf_res.get("incident_id")
            inc_uid = wf_res.get("incident_uid")
            resp_act = wf_res.get("response_action") or {}
            if inc_id is not None:
                inc_row = db.get(Incident, inc_id)
                if inc_row is not None:
                    inc_row.title = f"[Chatbot] {extraction.incident_type} ({priority_info['priority']} Priority)"
                    inc_row.severity = (
                        priority_info["priority"]
                        if priority_info["priority"] in {"Critical", "High", "Medium", "Low"}
                        else inc_row.severity
                    )
                    inc_row.attack_category = extraction.suspected_attack_category
                db.add(
                    ApprovalAuditLog(
                        incident_id=inc_id,
                        response_action_id=None,
                        actor_user_id=current_user.id,
                        actor_username=current_user.username,
                        actor_role=current_user.role,
                        decision="chatbot_triage_submitted",
                        previous_incident_status=None,
                        new_incident_status=inc_row.status if inc_row else "open",
                        policy_allowed=True,
                        policy_reason="Multilingual chatbot incident routed through six-agent investigation; simulation-only.",
                        simulation_mode=True,
                        reason=f"Reported via chatbot ({lang_name}); priority={priority_info['priority']}.",
                    )
                )
            workflow_info = {
                "executed": True,
                "incident_id": inc_id,
                "incident_uid": inc_uid,
                "investigation_status": (
                    "Completed Six-Agent Investigation" if wf_res.get("status") == "completed" else "Workflow Failed"
                ),
                "admin_escalation_status": (
                    "Pending Administrator Approval (Simulation Only)"
                    if resp_act.get("requires_approval") or solution["admin_assistance_required"]
                    else "Logged for Analyst Review (Simulation Only)"
                ),
                "simulation_mode": True,
            }
        except Exception as exc:
            logger.warning("Chatbot workflow invocation failed: %s", sanitize_exception(exc))
            workflow_info["investigation_status"] = "Investigation Deferred (Logged)"

    # 6. Build human-readable localized response
    if extraction.intent in {
        "password_recovery",
        "pin_recovery",
        "account_access_help",
        "wifi_troubleshooting",
        "internet_connectivity_help",
        "general_technical_support",
    }:
        en_summary = (
            f"Support Request ({extraction.incident_type}): No security attack indicators detected. "
            f"Recommended first step: {solution['immediate_actions'][0]}"
        )
    elif extraction.intent == "general_cybersecurity_question" and extraction.incident_type == "General Cybersecurity Question":
        en_summary = f"Informational Guidance: {solution['immediate_actions'][0]}"
    else:
        en_summary = (
            f"Detected '{extraction.incident_type}' with {priority_info['priority']} priority "
            f"(confidence: {extraction.confidence:.0%}). "
            f"Immediate step: {solution['immediate_actions'][0]}"
        )
    localized_reply, headers = localize_response_summary(en_summary, lang_code, trans_uncertain)

    assistant_msg = ChatbotMessage(
        session_id=session_obj.id,
        user_id=current_user.id,
        role="assistant",
        original_text=localized_reply,
        detected_language=lang_code,
        normalized_text=en_summary,
        translation_uncertain=trans_uncertain,
        extracted_json=extraction.model_dump(),
        priority=priority_info["priority"],
        confidence=extraction.confidence,
        incident_id=workflow_info["incident_id"],
    )
    db.add(assistant_msg)
    db.commit()

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return {
        "session_id": session_obj.id,
        "session_uid": session_obj.session_uid,
        "reply": localized_reply,
        "localized_headers": headers,
        "language": {
            "code": lang_code,
            "name": lang_name,
            "detection_confidence": lang_conf,
            "translation_uncertain": trans_uncertain,
            "translation_method": trans_method,
        },
        "intent": extraction.intent,
        "incident": {
            "intent": extraction.intent,
            "incident_type": extraction.incident_type,
            "suspected_attack_category": extraction.suspected_attack_category,
            "affected_asset": extraction.affected_asset,
            "source_ip": extraction.source_ip,
            "evidence_availability": extraction.evidence_availability,
            "uncertainty_reason": extraction.uncertainty_reason,
            "confidence": extraction.confidence,
        },
        "priority": priority_info,
        "recommendations": solution,
        "follow_up_questions": extraction.follow_up_questions,
        "workflow": workflow_info,
        "response_time_ms": elapsed_ms,
    }


@router.get("/sessions")
def list_chatbot_sessions(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    """List chatbot sessions owned by the current user (or all sessions for admin)."""
    q = db.query(ChatbotSession)
    if (current_user.role or "").lower() != "admin":
        q = q.filter(ChatbotSession.user_id == current_user.id)
    rows = q.order_by(ChatbotSession.updated_at.desc()).limit(50).all()
    return {
        "items": [
            {
                "id": s.id,
                "session_uid": s.session_uid,
                "user_id": s.user_id,
                "title": s.title,
                "created_at": s.created_at.isoformat(),
                "updated_at": s.updated_at.isoformat(),
            }
            for s in rows
        ]
    }


@router.get("/sessions/{session_id}")
def get_chatbot_session(
    session_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    """Retrieve conversation history for a chatbot session with RBAC enforcement."""
    session_obj = db.get(ChatbotSession, session_id)
    if session_obj is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Chatbot session not found.")
    _check_session_access(session_obj, current_user)

    msgs = (
        db.query(ChatbotMessage)
        .filter(ChatbotMessage.session_id == session_obj.id)
        .order_by(ChatbotMessage.created_at.asc(), ChatbotMessage.id.asc())
        .all()
    )
    return {
        "id": session_obj.id,
        "session_uid": session_obj.session_uid,
        "title": session_obj.title,
        "messages": [
            {
                "id": m.id,
                "role": m.role,
                "text": m.original_text,
                "detected_language": m.detected_language,
                "translation_uncertain": m.translation_uncertain,
                "priority": m.priority,
                "confidence": m.confidence,
                "incident_id": m.incident_id,
                "created_at": m.created_at.isoformat(),
            }
            for m in msgs
        ],
    }


@router.post("/sessions/{session_id}/escalate")
def escalate_chatbot_session(
    session_id: int,
    payload: EscalateSessionRequest | None = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    """Escalate a chat-reported incident for administrator review (no automatic containment)."""
    session_obj = db.get(ChatbotSession, session_id)
    if session_obj is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Chatbot session not found.")
    _check_session_access(session_obj, current_user)

    latest_with_inc = (
        db.query(ChatbotMessage)
        .filter(ChatbotMessage.session_id == session_obj.id, ChatbotMessage.incident_id.isnot(None))
        .order_by(ChatbotMessage.id.desc())
        .first()
    )
    if latest_with_inc is None or latest_with_inc.incident_id is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No linked security incident exists in this session to escalate.",
        )

    inc = db.get(Incident, latest_with_inc.incident_id)
    if inc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Linked incident not found.")

    note = (payload.reason or "").strip() if payload and payload.reason else "User requested administrator escalation from AI Assistant."
    db.add(
        ApprovalAuditLog(
            incident_id=inc.id,
            response_action_id=None,
            actor_user_id=current_user.id,
            actor_username=current_user.username,
            actor_role=current_user.role,
            decision="escalated_for_admin_review",
            previous_incident_status=inc.status,
            new_incident_status=inc.status,
            policy_allowed=True,
            policy_reason="Escalated via chatbot assistant; administrator approval required before any simulation.",
            simulation_mode=True,
            reason=note,
        )
    )
    db.commit()
    return {
        "escalated": True,
        "incident_id": inc.id,
        "incident_uid": inc.incident_uid,
        "admin_escalation_status": "Escalated for Administrator Review (Simulation Only)",
    }
