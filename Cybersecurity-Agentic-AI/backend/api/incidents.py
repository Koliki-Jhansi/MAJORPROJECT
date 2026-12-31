"""Incident management, human-in-the-loop approval, and safe response simulation API."""

from datetime import datetime, timezone
from typing import Any, Literal

from fastapi import APIRouter, Body, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from database.connection import get_db
from database.models import ApprovalAuditLog, DetectionResult, Incident, ResponseAction, User
from security.playbooks import get_response_playbook
from security.policies import (
    INCIDENT_STATUS_OPEN,
    INCIDENT_STATUS_REJECTED,
    INCIDENT_STATUS_RESOLVED,
    INCIDENT_STATUS_SIMULATED_RESPONSE,
    derive_incident_status,
    evaluate_response_policy,
    get_action_impact_metadata,
)
from security.response_simulator import execute_simulated_response
from services.auth_service import get_current_user

router = APIRouter(prefix="/api/incidents", tags=["Incidents"])
response_router = APIRouter(prefix="/api/response", tags=["Response Simulation"])


class SimulateResponseRequest(BaseModel):
    """Request to evaluate policy and simulate a response action for an incident."""

    incident_id: int
    action_type: str = Field(default="simulate_block_ip", max_length=64)
    target_ip: str | None = Field(default=None, max_length=64)
    approved: bool = False
    reason: str | None = Field(default=None, max_length=1000)


class ApprovalDecisionRequest(BaseModel):
    """Optional analyst/admin rationale when approving or rejecting incident response actions."""

    reason: str | None = Field(default=None, max_length=1000)


class AnalystReviewRequest(BaseModel):
    """Authenticated analyst/admin review assessment and notes (does not approve responses)."""

    assessment: Literal["true_positive", "false_positive", "needs_escalation", "inconclusive"]
    notes: str = Field(..., min_length=1, max_length=2000)


def _serialize_approval_audit(entry: ApprovalAuditLog) -> dict[str, Any]:
    """Serialize an ApprovalAuditLog ORM row."""
    return {
        "id": entry.id,
        "incident_id": entry.incident_id,
        "response_action_id": entry.response_action_id,
        "actor_user_id": entry.actor_user_id,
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


def _record_approval_audit(
    db: Session,
    *,
    incident_id: int,
    response_action_id: int | None,
    actor: User,
    decision: str,
    previous_incident_status: str | None,
    new_incident_status: str | None,
    policy_allowed: bool,
    policy_reason: str,
    simulation_mode: bool,
    reason: str | None = None,
) -> ApprovalAuditLog:
    """Persist an immutable human/policy approval audit entry."""
    entry = ApprovalAuditLog(
        incident_id=incident_id,
        response_action_id=response_action_id,
        actor_user_id=actor.id,
        actor_username=actor.username,
        actor_role=actor.role,
        decision=decision,
        previous_incident_status=previous_incident_status,
        new_incident_status=new_incident_status,
        policy_allowed=policy_allowed,
        policy_reason=policy_reason,
        simulation_mode=simulation_mode,
        reason=reason.strip() if reason and reason.strip() else None,
    )
    db.add(entry)
    return entry


def _build_attack_response_guidance(inc: Incident, det: Any) -> dict[str, Any]:
    """Build plain-English, attack-specific response guidance for the selected incident."""
    category = str(inc.attack_category or (det.attack_category if det else None) or "Suspicious Activity").strip()
    cat_lower = category.lower()
    predicted_label = str(det.predicted_label).strip() if (det and det.predicted_label) else category
    confidence_pct = f"{float(det.confidence) * 100:.1f}%" if (det and det.confidence is not None) else "unknown"
    risk_level = str(inc.severity or (inc.risk_assessment.risk_level if inc.risk_assessment else "Unknown")).strip()
    risk_score = inc.risk_assessment.risk_score if inc.risk_assessment else None
    risk_phrase = (
        f"{risk_level} risk (score {risk_score}/100)"
        if risk_score is not None
        else f"{risk_level} risk"
    )

    src_ip = inc.event.source_ip if (inc.event and inc.event.source_ip) else "an unidentified source address"
    dst_ip = inc.event.destination_ip if (inc.event and inc.event.destination_ip) else "your protected server"
    dst_port = inc.event.destination_port if inc.event else None
    protocol = str(inc.event.protocol).upper() if (inc.event and inc.event.protocol) else "network"
    target_desc = f"{dst_ip} on port {dst_port}" if dst_port is not None else dst_ip

    if "ddos" in cat_lower:
        attack_title = "Distributed Denial of Service (DDoS) Flood"
        what_happened = (
            f"Our monitoring system flagged traffic coming from {src_ip} toward {target_desc} over {protocol} "
            f"that looks like a Distributed Denial of Service (DDoS) attack — an attempt to overwhelm a server "
            f"with a huge wave of connection requests. The machine-learning model predicted this as '{predicted_label}' "
            f"with {confidence_pct} confidence and rated it as {risk_phrase}."
        )
        why_dangerous = (
            f"If this traffic continues unchecked, it can use up the bandwidth, memory, and processing power of {dst_ip}. "
            "That can make your website, API, or internal services slow down, time out, or go completely offline for normal users."
        )
        steps = [
            f"Check recent traffic volume and active connections targeting {target_desc} so you can see whether {src_ip} is actually flooding the server or just sending a normal burst of legitimate requests.",
            f"Verify who owns {src_ip} before blocking it, because a shared office gateway, proxy, or cloud load balancer can look like a flood source and blocking it by mistake could cut off real users.",
            "Review your perimeter firewall and load-balancer logs to confirm whether many connections are arriving rapidly or being left half-open, which helps you choose the right filter rule.",
            f"Ask your network or firewall administrator to apply rate limiting or temporary traffic filtering for {src_ip} if the logs confirm abusive volume, preventing the flood from reaching your application.",
            f"Keep watching the response time, error rate, and CPU load on {dst_ip} over the next hour to make sure the server stays healthy and stable.",
        ]
        how_it_helps = (
            f"Following these steps confirms whether a real flood is happening, protects {dst_ip} from being overloaded, "
            "and keeps legitimate users connected without accidentally blocking normal business traffic."
        )
    elif "dos" in cat_lower:
        attack_title = "Denial of Service (DoS) Resource Exhaustion"
        what_happened = (
            f"Our monitoring system noticed unusual {protocol} traffic from {src_ip} to {target_desc} that matches "
            f"a Denial of Service (DoS) pattern — where a single source tries to tie up a server's connections or resources. "
            f"The model predicted '{predicted_label}' with {confidence_pct} confidence ({risk_phrase})."
        )
        why_dangerous = (
            f"Even from a single computer, a DoS pattern can hold open too many connections or trigger heavy work on {dst_ip}, "
            "causing the server to freeze, drop legitimate requests, or crash."
        )
        steps = [
            f"Check the server's active connections from {src_ip} to {target_desc} to see if connections are staying open unusually long or repeating rapidly, which confirms whether the server is actually being tied up.",
            f"Verify whether {src_ip} belongs to a legitimate internal tool, automated test, or backup job so you do not disrupt normal operations.",
            "Review your web server or firewall timeout and connection-limit logs to see if single-source limits are being hit.",
            f"Apply or tighten per-source connection limits and idle timeouts, and temporarily block {src_ip} at the firewall only if the logs confirm malicious abuse.",
            f"Monitor {dst_ip} memory, CPU, and availability afterward to verify that normal service performance has returned.",
        ]
        how_it_helps = (
            "Checking connection behavior and applying per-source limits stops one sender from monopolizing your server, "
            "restoring reliable access for everyone else."
        )
    elif "brute" in cat_lower or "patator" in cat_lower:
        attack_title = "Brute-Force Login Attempt"
        what_happened = (
            f"Our monitoring system detected {protocol} traffic from {src_ip} aimed at {target_desc} that resembles "
            f"a brute-force login attack — where someone repeatedly guesses usernames and passwords to break into an account. "
            f"The model predicted '{predicted_label}' with {confidence_pct} confidence ({risk_phrase})."
        )
        why_dangerous = (
            "If an attacker guesses a weak or reused password, they can log into your server or application as a legitimate user, "
            "steal sensitive data, change settings, or install malicious software."
        )
        steps = [
            f"Check your login and authentication logs on {dst_ip} for repeated failed sign-in attempts from {src_ip}, because those logs prove whether someone is actually trying to guess passwords.",
            "Look closely to see if any login from that source actually succeeded, since a successful sign-in after many failures means an account may already be compromised.",
            f"Verify whether {src_ip} is an authorized employee, VPN, or automated service with a misconfigured password before taking blocking action.",
            "Enable account lockout thresholds, multi-factor authentication (MFA), and login rate limiting so automated password-guessing tools are stopped automatically.",
            "Reset passwords immediately for any user accounts that were targeted heavily or showed unusual login activity.",
        ]
        how_it_helps = (
            "Reviewing authentication logs and adding rate limits and MFA prevents unauthorized account access and ensures "
            "that even a guessed password cannot be used to break in."
        )
    elif "web" in cat_lower or "sql" in cat_lower or "xss" in cat_lower:
        attack_title = "Web Application Attack Attempt"
        what_happened = (
            f"Our monitoring system flagged {protocol} traffic from {src_ip} targeting {target_desc} that resembles "
            f"a web application attack ({predicted_label}) — where an attacker sends specially crafted input to trick a website or database. "
            f"The model predicted this with {confidence_pct} confidence ({risk_phrase})."
        )
        why_dangerous = (
            "Successful web attacks such as SQL injection or cross-site scripting (XSS) can expose private customer records, "
            "corrupt database tables, hijack user sessions, or allow attackers to run unauthorized actions inside your web application."
        )
        steps = [
            f"Inspect your web server and reverse-proxy access logs around the time of this alert for requests from {src_ip} to {target_desc} containing unusual symbols, database keywords, or script tags, which tells you what the sender actually tried to do.",
            "Check which specific web page or API endpoint was targeted and test whether it properly validates and cleans user input.",
            "Look at your application and database error logs to verify that no unexpected errors, data leaks, or unauthorized record changes occurred.",
            "Turn on or tighten Web Application Firewall (WAF) rules and update the affected code to use parameterized database queries and strict input validation.",
            f"Continue monitoring requests from {src_ip} and to that endpoint to make sure any follow-up attempts are blocked.",
        ]
        how_it_helps = (
            "Checking the web logs and fixing input validation closes the underlying weakness in the application, "
            "protecting both your database and your users from future attempts."
        )
    elif "scan" in cat_lower or "recon" in cat_lower:
        attack_title = "Network Port Scan / Reconnaissance"
        what_happened = (
            f"Our monitoring system observed {protocol} traffic from {src_ip} toward {target_desc} that looks like "
            f"a port scan — a technique where someone probes a server to see which network ports and services are open. "
            f"The model predicted '{predicted_label}' with {confidence_pct} confidence ({risk_phrase})."
        )
        why_dangerous = (
            "A port scan does not break in by itself, but attackers often run scans first to map out your server, "
            "find outdated software, and locate exposed services they can target next."
        )
        steps = [
            f"Check your firewall logs to see how many ports {src_ip} tried to reach on {dst_ip} and whether any of those ports actually responded.",
            f"Confirm whether {src_ip} is an authorized IT security scanner or monitoring tool so you do not block legitimate maintenance checks.",
            f"Review the services listening on {dst_ip} and close or restrict any ports that do not need to be reachable from outside.",
            "Ensure automated scan-detection alerts are active so you are notified if the same source moves from scanning to an actual attack.",
        ]
        how_it_helps = (
            "Closing unnecessary ports shrinks the ways an attacker can reach your server and turns an early probe into a harmless dead end."
        )
    elif "bot" in cat_lower:
        attack_title = "Suspected Botnet or Automated Remote-Control Traffic"
        what_happened = (
            f"Our monitoring system flagged {protocol} communication between {src_ip} and {target_desc} that matches "
            f"botnet-style behavior — automated traffic often used by infected devices to check in with a remote control server. "
            f"The model predicted '{predicted_label}' with {confidence_pct} confidence ({risk_phrase})."
        )
        why_dangerous = (
            "If a device on your network is infected with botnet malware, attackers can remotely steal data, "
            "spread malware to other computers, or use your systems to attack other organizations."
        )
        steps = [
            f"Check whether {src_ip} or {dst_ip} is an internal device making repeated, clockwork-like connections, which is a common sign of automated malware check-ins.",
            "Review DNS and web-proxy logs for that device to see if it tried to look up unfamiliar or suspicious domain names.",
            "Run a full antivirus or endpoint security scan on the internal host to check for unauthorized background programs.",
            "If an infection is confirmed, disconnect that device from the network until it is cleaned and verified safe.",
        ]
        how_it_helps = (
            "Finding and isolating an infected host early stops attackers from using it for remote control, data theft, or lateral spread."
        )
    elif "infiltrat" in cat_lower or "exploit" in cat_lower:
        attack_title = f"Suspected Network Intrusion ({category})"
        what_happened = (
            f"Our monitoring system detected {protocol} activity between {src_ip} and {target_desc} that resembles "
            f"an intrusion or exploit attempt ({predicted_label}). The model predicted this with {confidence_pct} confidence ({risk_phrase})."
        )
        why_dangerous = (
            "Exploit or infiltration activity means an attacker may be trying to take advantage of a software flaw "
            "to gain unauthorized access inside your network and move to other servers."
        )
        steps = [
            f"Review firewall, authentication, and system logs for {dst_ip} around the alert time to see if any unusual sessions or logins occurred from {src_ip}.",
            "Check whether the software running on the targeted port is missing any recent security updates or patches.",
            "Inspect the host for newly created user accounts, unexpected scheduled tasks, or unfamiliar running processes.",
            "Apply missing security patches and temporarily isolate the affected account or service if unauthorized access is confirmed.",
        ]
        how_it_helps = (
            "Confirming log activity and patching vulnerable software stops an attacker from gaining a foothold or spreading further."
        )
    else:
        attack_title = f"Suspicious Network Activity ({category})"
        what_happened = (
            f"Our monitoring system flagged {protocol} traffic from {src_ip} toward {target_desc} as potentially malicious. "
            f"The model predicted '{predicted_label}' with {confidence_pct} confidence ({risk_phrase})."
        )
        why_dangerous = (
            "Even when an alert does not match a single narrow pattern, unusual traffic can indicate probing, "
            "misconfiguration, or an early-stage attempt to disrupt or access your systems."
        )
        steps = [
            f"Review firewall and server logs for traffic between {src_ip} and {target_desc} to understand what the connection was doing.",
            f"Verify whether {src_ip} is a known user, partner, or internal service.",
            "Check the targeted server for unusual errors, failed logins, or unexpected resource usage.",
            "Keep monitoring for repeated alerts from the same source before deciding whether to block it.",
        ]
        how_it_helps = (
            "Checking the surrounding logs gives you the context needed to respond safely without interrupting legitimate work."
        )

    inv_ev = inc.investigation.evidence if (inc.investigation and isinstance(inc.investigation.evidence, dict)) else {}
    inferred = inv_ev.get("inferred_findings") if isinstance(inv_ev.get("inferred_findings"), dict) else {}
    score_bd = inc.risk_assessment.score_breakdown if (inc.risk_assessment and isinstance(inc.risk_assessment.score_breakdown, dict)) else {}
    low_cov = bool(inferred.get("low_feature_coverage") or score_bd.get("low_feature_coverage"))
    pop_count = inferred.get("populated_feature_count") or score_bd.get("populated_feature_count")
    tot_count = inferred.get("total_feature_count") or score_bd.get("total_feature_count")

    observations: list[str] = [
        "This alert is an automated machine-learning prediction based on network traffic statistics, not a guaranteed confirmation of an attack. Always verify with your server and firewall logs before blocking an IP address.",
        "No automatic firewall rules or system changes have been applied; this system only provides safe guidance.",
    ]
    if low_cov:
        cov_phrase = (
            f" ({pop_count} out of {tot_count} expected traffic measurements were available)"
            if pop_count is not None and tot_count is not None
            else ""
        )
        observations.append(
            f"Important data limitation: Only partial network telemetry was available for this event{cov_phrase}. "
            "Missing measurements were filled in with typical averages, which makes the machine-learning confidence score less reliable."
        )
    if inc.investigation and inc.investigation.unavailable_data:
        observations.append(
            "Additional packet contents, host process details, and external IP reputation lookups were not available during this automated check, so manual log verification is essential."
        )

    important_observation = " ".join(observations)

    return {
        "attack_category": category,
        "attack_title": attack_title,
        "what_happened": what_happened,
        "why_dangerous": why_dangerous,
        "what_should_you_do": steps,
        "how_it_helps": how_it_helps,
        "important_observation": important_observation,
        "summary": what_happened,
        "steps": steps,
        "evidence_caveats": observations,
        "simulation_only": True,
    }


@router.get("")
def list_incidents(
    severity: str | None = None,
    status_filter: str | None = Query(default=None, alias="status"),
    malicious_only: bool = Query(default=False),
    limit: int = Query(default=50, ge=1, le=500),
    db: Session = Depends(get_db),
    _current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    """List recorded security incidents."""
    query = db.query(Incident)
    if severity:
        query = query.filter(Incident.severity == severity)
    if status_filter:
        query = query.filter(Incident.status == status_filter)

    rows = (
        query.order_by(Incident.created_at.desc(), Incident.id.desc())
        .limit(limit if not malicious_only else min(500, max(limit * 3, 200)))
        .all()
    )
    items = []
    for inc in rows:
        det = inc.event.detection_results[-1] if (inc.event and inc.event.detection_results) else None
        is_malicious = bool(det.is_malicious) if det is not None else False
        predicted_label = det.predicted_label if det is not None else None
        confidence = det.confidence if det is not None else None

        if malicious_only:
            lbl_lower = str(predicted_label or "").strip().lower()
            cat_lower = str(inc.attack_category or "").strip().lower()
            if det is None or not is_malicious or lbl_lower in {"benign", "normal", "0", ""} or cat_lower in {"benign", "normal", ""}:
                continue

        risk_score = inc.risk_assessment.risk_score if inc.risk_assessment else None
        items.append(
            {
                "id": inc.id,
                "incident_uid": inc.incident_uid,
                "title": inc.title,
                "attack_category": inc.attack_category,
                "predicted_label": predicted_label,
                "is_malicious": is_malicious,
                "confidence": confidence,
                "severity": inc.severity,
                "status": inc.status,
                "risk_score": risk_score,
                "source_ip": inc.event.source_ip if inc.event else None,
                "destination_ip": inc.event.destination_ip if inc.event else None,
                "created_at": inc.created_at.isoformat(),
            }
        )
        if len(items) >= limit:
            break
    return {"count": len(items), "items": items}


def _build_incident_timeline(inc: Incident, det: DetectionResult | None) -> list[dict[str, Any]]:
    """Build a chronological lifecycle timeline from detection through simulated verification."""
    events: list[dict[str, Any]] = []
    if det is not None and det.created_at is not None:
        events.append(
            {
                "stage": "detection",
                "title": "Threat Detection",
                "timestamp": det.created_at.isoformat(),
                "status": "completed",
                "detail": (
                    f"Model '{det.model_name}' classified traffic as '{det.predicted_label}' "
                    f"({det.attack_category}) with {det.confidence:.1%} confidence."
                ),
            }
        )
    if inc.investigation is not None and inc.investigation.created_at is not None:
        events.append(
            {
                "stage": "investigation",
                "title": "Threat Investigation",
                "timestamp": inc.investigation.created_at.isoformat(),
                "status": "completed",
                "detail": inc.investigation.summary or "Separated observed, historical, and inferred evidence.",
            }
        )
    if inc.risk_assessment is not None and inc.risk_assessment.created_at is not None:
        events.append(
            {
                "stage": "risk_assessment",
                "title": "Risk Assessment",
                "timestamp": inc.risk_assessment.created_at.isoformat(),
                "status": "completed",
                "detail": (
                    f"Assigned {inc.risk_assessment.risk_level} risk "
                    f"({inc.risk_assessment.risk_score:.1f}/100)."
                ),
            }
        )
    for act in inc.response_actions:
        if act.created_at is not None:
            events.append(
                {
                    "stage": "recommendation",
                    "title": f"Response Recommended ({act.action_type})",
                    "timestamp": act.created_at.isoformat(),
                    "status": act.approval_status,
                    "detail": (act.details or {}).get("recommendation_rationale") or act.policy_reason,
                }
            )
    for entry in inc.approval_audit_logs:
        if entry.created_at is not None:
            events.append(
                {
                    "stage": "approval_or_rejection",
                    "title": f"Decision: {entry.decision}",
                    "timestamp": entry.created_at.isoformat(),
                    "status": entry.decision,
                    "actor": f"{entry.actor_username} ({entry.actor_role})",
                    "detail": entry.reason or entry.policy_reason,
                }
            )
    for act in inc.response_actions:
        details = act.details if isinstance(act.details, dict) else {}
        if act.executed_at is not None:
            events.append(
                {
                    "stage": "simulated_execution",
                    "title": f"Simulated Execution ({act.action_type})",
                    "timestamp": act.executed_at.isoformat(),
                    "status": details.get("lifecycle_state") or act.execution_status,
                    "detail": details.get("outcome_summary")
                    or details.get("message")
                    or "Executed strictly in simulation mode (no live firewall changes).",
                }
            )
        ver = details.get("verification")
        if isinstance(ver, dict) and ver.get("verified_at"):
            events.append(
                {
                    "stage": "verification",
                    "title": "Response Verification",
                    "timestamp": ver["verified_at"],
                    "status": ver.get("verification_outcome", "verified_simulation"),
                    "detail": ver.get("verification_summary")
                    or "Verified simulation-only state; host and network untouched.",
                }
            )
    events.sort(key=lambda item: str(item.get("timestamp") or ""))
    return events


@router.get("/by-event/{event_id}")
def get_incident_by_event(
    event_id: int,
    db: Session = Depends(get_db),
    _current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    """Retrieve the latest persisted incident for a given network event ID, if one exists."""
    inc = (
        db.query(Incident)
        .filter(Incident.event_id == event_id)
        .order_by(Incident.id.desc())
        .first()
    )
    if inc is None:
        return {"found": False, "incident": None}
    return {"found": True, "incident": get_incident_details(inc.id, db=db, _current_user=_current_user)}


@router.get("/{incident_id}")
def get_incident_details(
    incident_id: int,
    db: Session = Depends(get_db),
    _current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    """Return full incident investigation, MITRE mapping, risk breakdown, and response history."""
    inc = db.get(Incident, incident_id)
    if inc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found.")

    det = inc.event.detection_results[-1] if (inc.event and inc.event.detection_results) else None
    risk_breakdown = inc.risk_assessment.score_breakdown if inc.risk_assessment else {}
    playbook = get_response_playbook(
        attack_category=(det.predicted_label if det else None) or inc.attack_category,
        severity=inc.severity,
        source_ip=inc.event.source_ip if inc.event else None,
        ml_confidence=det.confidence if det else None,
        is_malicious=det.is_malicious if det else True,
        low_feature_coverage=bool((risk_breakdown or {}).get("low_feature_coverage", False)),
        ml_ids_conflict=bool((risk_breakdown or {}).get("ml_ids_conflict", False)),
    )
    timeline = _build_incident_timeline(inc, det)
    return {
        "id": inc.id,
        "incident_uid": inc.incident_uid,
        "title": inc.title,
        "attack_category": inc.attack_category,
        "severity": inc.severity,
        "status": inc.status,
        "is_actual_containment": False,
        "summary": inc.summary,
        "created_at": inc.created_at.isoformat(),
        "playbook": playbook,
        "timeline": timeline,
        "event": {
            "id": inc.event.id,
            "source_type": inc.event.source_type,
            "label_provenance": inc.event.label_provenance,
            "source_ip": inc.event.source_ip,
            "destination_ip": inc.event.destination_ip,
            "source_port": inc.event.source_port,
            "destination_port": inc.event.destination_port,
            "protocol": inc.event.protocol,
        }
        if inc.event
        else None,
        "detection": {
            "predicted_label": det.predicted_label,
            "attack_category": det.attack_category,
            "is_malicious": det.is_malicious,
            "confidence": det.confidence,
            "model_name": det.model_name,
        }
        if det
        else None,
        "recommended_solution": _build_attack_response_guidance(inc, det),
        "investigation": {
            "evidence": inc.investigation.evidence,
            "mitre_tactics": inc.investigation.mitre_tactics,
            "mitre_techniques": inc.investigation.mitre_techniques,
            "unavailable_data": inc.investigation.unavailable_data,
            "summary": inc.investigation.summary,
        }
        if inc.investigation
        else None,
        "report_json": inc.report_json,
        "evidence_assessment": {
            "evidence_status": (
                (inc.response_actions[0].details or {}).get("evidence_status")
                if inc.response_actions and isinstance(inc.response_actions[0].details, dict)
                else None
            )
            or (
                "insufficient_or_conflicting"
                if (inc.risk_assessment and (inc.risk_assessment.score_breakdown or {}).get("ml_ids_conflict"))
                else "sufficient"
            ),
            "uncertainty_reason": (
                (inc.response_actions[0].details or {}).get("uncertainty_reason")
                if inc.response_actions and isinstance(inc.response_actions[0].details, dict)
                else None
            ),
            "ml_evidence": (inc.report_json or {}).get("ml_evidence"),
            "ids_evidence": (inc.report_json or {}).get("ids_evidence")
            or ((inc.risk_assessment.score_breakdown or {}).get("ids_evidence") if inc.risk_assessment else None),
            "evidence_conflict": (inc.report_json or {}).get("evidence_conflict")
            or {
                "ml_ids_conflict": bool(
                    (inc.risk_assessment.score_breakdown or {}).get("ml_ids_conflict", False)
                )
                if inc.risk_assessment
                else False,
                "human_review_required": bool(
                    (inc.risk_assessment.score_breakdown or {}).get("human_review_required", False)
                )
                if inc.risk_assessment
                else False,
            },
        },
        "risk_assessment": {
            "risk_score": inc.risk_assessment.risk_score,
            "risk_level": inc.risk_assessment.risk_level,
            "score_breakdown": inc.risk_assessment.score_breakdown,
            "explanation": inc.risk_assessment.explanation,
        }
        if inc.risk_assessment
        else None,
        "response_actions": [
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
                "approved_by_id": act.approved_by_id,
                "approved_by_username": act.approved_by.username if act.approved_by else None,
                "approved_by_role": act.approved_by.role if act.approved_by else None,
                "approved_at": act.approved_at.isoformat() if act.approved_at else None,
                "executed_at": act.executed_at.isoformat() if act.executed_at else None,
                "recommendation_rationale": (act.details or {}).get("recommendation_rationale"),
                "expected_outcome": (act.details or {}).get("expected_outcome"),
                "potential_impact": (act.details or {}).get("potential_impact"),
                "recommended_actions": (act.details or {}).get("recommended_actions"),
                "details": act.details,
                "created_at": act.created_at.isoformat(),
            }
            for act in inc.response_actions
        ],
        "review_notes": [
            {
                "id": entry.id,
                "incident_id": entry.incident_id,
                "reviewer_username": entry.actor_username,
                "reviewer_role": entry.actor_role,
                "assessment": entry.decision.split(":", 1)[1],
                "notes": entry.reason,
                "incident_status_at_review": entry.previous_incident_status,
                "created_at": entry.created_at.isoformat(),
            }
            for entry in inc.approval_audit_logs
            if str(entry.decision or "").startswith("analyst_review:")
        ],
        "approval_history": [
            _serialize_approval_audit(entry) for entry in inc.approval_audit_logs
        ],
    }


def _require_reviewer(current_user: User) -> None:
    """Enforce analyst or administrator role for incident review and audit history access."""
    if (current_user.role or "").strip().lower() not in {"analyst", "admin"}:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Analyst or administrator role is required to review incidents or access audit history.",
        )


@router.get("/{incident_id}/approval-history")
def get_incident_approval_history(
    incident_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    """Return the chronological auditable approval history for an incident."""
    _require_reviewer(current_user)
    inc = db.get(Incident, incident_id)
    if inc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found.")

    items = [_serialize_approval_audit(entry) for entry in inc.approval_audit_logs]
    return {
        "incident_id": inc.id,
        "incident_uid": inc.incident_uid,
        "incident_status": inc.status,
        "count": len(items),
        "items": items,
    }


def _require_admin(current_user: User) -> None:
    """Enforce administrator role for high-impact incident approval/rejection."""
    if (current_user.role or "").strip().lower() != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrator role is required to approve or reject incident responses.",
        )


@router.post("/{incident_id}/review", status_code=status.HTTP_201_CREATED)
def submit_incident_review(
    incident_id: int,
    payload: AnalystReviewRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    """Record an authenticated analyst/admin review assessment and notes without approving responses."""
    _require_reviewer(current_user)
    inc = db.get(Incident, incident_id)
    if inc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found.")

    cleaned_notes = payload.notes.strip()
    if not cleaned_notes:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Review notes cannot be empty.",
        )

    entry = _record_approval_audit(
        db,
        incident_id=inc.id,
        response_action_id=None,
        actor=current_user,
        decision=f"analyst_review:{payload.assessment}",
        previous_incident_status=inc.status,
        new_incident_status=inc.status,
        policy_allowed=True,
        policy_reason=f"Analyst review recorded ({payload.assessment}) without response approval.",
        simulation_mode=True,
        reason=cleaned_notes,
    )
    db.commit()
    db.refresh(entry)
    return {
        "id": entry.id,
        "incident_id": inc.id,
        "incident_uid": inc.incident_uid,
        "incident_status": inc.status,
        "reviewer_username": current_user.username,
        "reviewer_role": current_user.role,
        "assessment": payload.assessment,
        "notes": cleaned_notes,
        "created_at": entry.created_at.isoformat(),
    }


@router.post("/{incident_id}/approve")
def approve_incident_response(
    incident_id: int,
    payload: ApprovalDecisionRequest | None = Body(default=None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    """Approve pending high-impact response actions and execute them in simulation mode."""
    _require_admin(current_user)
    inc = db.get(Incident, incident_id)
    if inc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found.")
    if inc.status == INCIDENT_STATUS_RESOLVED:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot approve response actions for an already resolved incident.",
        )

    pending = [act for act in inc.response_actions if act.approval_status == "pending"]
    if not pending:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No pending response actions exist for this incident.",
        )

    previous_status = inc.status
    decision_reason = payload.reason if payload else None
    executed_actions = []
    now_ts = datetime.now(timezone.utc)
    for act in pending:
        decision = evaluate_response_policy(
            action_type=act.action_type,
            risk_level=inc.severity,
            target_ip=act.target_ip,
        )
        sim_result = execute_simulated_response(
            decision=decision,
            incident_uid=inc.incident_uid,
            approved=True,
        )
        act.approval_status = "approved" if decision.policy_allowed else "rejected_by_policy"
        act.execution_status = sim_result["execution_status"]
        act.approved_by_id = current_user.id
        act.approved_at = now_ts
        if sim_result["executed"]:
            act.executed_at = now_ts
        prior_details = dict(act.details) if isinstance(act.details, dict) else {}
        merged_details = {**prior_details, **sim_result}
        act.details = merged_details
        executed_actions.append(
            {
                "action_id": act.id,
                "action_type": act.action_type,
                "approval_status": act.approval_status,
                "execution_status": act.execution_status,
                "details": merged_details,
            }
        )

    new_status = (
        INCIDENT_STATUS_SIMULATED_RESPONSE
        if any(item["execution_status"] == "simulated" for item in executed_actions)
        else INCIDENT_STATUS_OPEN
    )
    inc.status = new_status

    for item in executed_actions:
        act_obj = next(a for a in pending if a.id == item["action_id"])
        _record_approval_audit(
            db,
            incident_id=inc.id,
            response_action_id=act_obj.id,
            actor=current_user,
            decision=item["approval_status"],
            previous_incident_status=previous_status,
            new_incident_status=new_status,
            policy_allowed=bool(act_obj.policy_allowed),
            policy_reason=str(act_obj.policy_reason),
            simulation_mode=bool(act_obj.simulation_mode),
            reason=decision_reason,
        )

    db.commit()
    return {
        "incident_id": inc.id,
        "incident_uid": inc.incident_uid,
        "incident_status": inc.status,
        "is_actual_containment": False,
        "simulation_notice": "Executed in simulation mode only; no live firewall or network containment applied.",
        "approved_by": current_user.username,
        "approved_by_role": current_user.role,
        "approved_at": now_ts.isoformat(),
        "reason": decision_reason.strip() if decision_reason and decision_reason.strip() else None,
        "actions": executed_actions,
    }


@router.post("/{incident_id}/reject")
def reject_incident_response(
    incident_id: int,
    payload: ApprovalDecisionRequest | None = Body(default=None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    """Reject pending response actions for an incident."""
    _require_admin(current_user)
    inc = db.get(Incident, incident_id)
    if inc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found.")
    if inc.status == INCIDENT_STATUS_RESOLVED:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot reject response actions for an already resolved incident.",
        )

    decision_reason = (payload.reason or "").strip() if payload and payload.reason else ""
    if not decision_reason:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="A rejection reason is required.",
        )

    pending = [act for act in inc.response_actions if act.approval_status == "pending"]
    if not pending:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No pending response actions exist for this incident.",
        )

    previous_status = inc.status
    now_ts = datetime.now(timezone.utc)
    for act in pending:
        act.approval_status = "rejected"
        act.execution_status = "skipped"
        act.approved_by_id = current_user.id
        act.approved_at = now_ts
        _record_approval_audit(
            db,
            incident_id=inc.id,
            response_action_id=act.id,
            actor=current_user,
            decision="rejected",
            previous_incident_status=previous_status,
            new_incident_status=INCIDENT_STATUS_REJECTED,
            policy_allowed=bool(act.policy_allowed),
            policy_reason=str(act.policy_reason),
            simulation_mode=bool(act.simulation_mode),
            reason=decision_reason,
        )

    inc.status = INCIDENT_STATUS_REJECTED
    db.commit()
    return {
        "incident_id": inc.id,
        "incident_uid": inc.incident_uid,
        "incident_status": inc.status,
        "rejected_by": current_user.username,
        "rejected_by_role": current_user.role,
        "rejected_at": now_ts.isoformat(),
        "reason": decision_reason.strip() if decision_reason and decision_reason.strip() else None,
    }


@router.post("/{incident_id}/resolve")
def resolve_incident(
    incident_id: int,
    payload: ApprovalDecisionRequest | None = Body(default=None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    """Mark a reviewed incident as resolved once no pending approval actions remain."""
    _require_reviewer(current_user)
    inc = db.get(Incident, incident_id)
    if inc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found.")

    pending = [act for act in inc.response_actions if act.approval_status == "pending"]
    if pending:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Approve or reject pending response actions before resolving this incident.",
        )

    if inc.status == INCIDENT_STATUS_RESOLVED:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Incident is already marked as resolved.",
        )

    previous_status = inc.status
    decision_reason = payload.reason if payload else None
    now_ts = datetime.now(timezone.utc)
    inc.status = INCIDENT_STATUS_RESOLVED
    _record_approval_audit(
        db,
        incident_id=inc.id,
        response_action_id=None,
        actor=current_user,
        decision=INCIDENT_STATUS_RESOLVED,
        previous_incident_status=previous_status,
        new_incident_status=INCIDENT_STATUS_RESOLVED,
        policy_allowed=True,
        policy_reason="Incident marked resolved after analyst/admin review.",
        simulation_mode=True,
        reason=decision_reason,
    )
    db.commit()

    return {
        "incident_id": inc.id,
        "incident_uid": inc.incident_uid,
        "incident_status": inc.status,
        "is_actual_containment": False,
        "resolved_by": current_user.username,
        "resolved_by_role": current_user.role,
        "resolved_at": now_ts.isoformat(),
        "reason": decision_reason.strip() if decision_reason and decision_reason.strip() else None,
    }


@response_router.post("/simulate", status_code=status.HTTP_201_CREATED)
def simulate_response_action(
    payload: SimulateResponseRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    """Validate and simulate a response action for an incident under security policies."""
    inc = db.get(Incident, payload.incident_id)
    if inc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found.")

    target_ip = payload.target_ip or (inc.event.source_ip if inc.event else None)
    decision = evaluate_response_policy(
        action_type=payload.action_type,
        risk_level=inc.severity,
        target_ip=target_ip,
    )
    if payload.approved and decision.requires_approval:
        _require_admin(current_user)

    sim_result = execute_simulated_response(
        decision=decision,
        incident_uid=inc.incident_uid,
        approved=payload.approved,
    )
    impact_meta = get_action_impact_metadata(decision.action_type)
    enriched_details = {
        **sim_result,
        "recommendation_rationale": (
            f"Operator-initiated simulation of '{decision.action_type}' for {inc.severity} {inc.attack_category} "
            f"targeting {target_ip or 'unspecified IP'}."
        ),
        "expected_outcome": impact_meta["expected_outcome"],
        "potential_impact": impact_meta["potential_impact"],
    }

    if not decision.policy_allowed:
        approval_status = "rejected_by_policy"
    elif decision.requires_approval and not payload.approved:
        approval_status = "pending"
    elif decision.requires_approval and payload.approved:
        approval_status = "approved"
    else:
        approval_status = "auto_approved"

    now_ts = datetime.now(timezone.utc)
    action_row = ResponseAction(
        incident_id=inc.id,
        action_type=decision.action_type,
        target_ip=decision.target_ip,
        policy_allowed=decision.policy_allowed,
        policy_reason=decision.reason,
        simulation_mode=decision.simulation_mode,
        requires_approval=decision.requires_approval,
        approval_status=approval_status,
        execution_status=sim_result["execution_status"],
        approved_by_id=current_user.id if payload.approved else None,
        approved_at=now_ts if payload.approved else None,
        executed_at=now_ts if sim_result["executed"] else None,
        details=enriched_details,
    )
    previous_status = inc.status
    db.add(action_row)
    db.flush()

    derived_status = derive_incident_status(
        approval_status=approval_status,
        execution_status=sim_result["execution_status"],
        simulation_mode=decision.simulation_mode,
    )
    if sim_result["executed"] or approval_status == "pending":
        inc.status = derived_status

    _record_approval_audit(
        db,
        incident_id=inc.id,
        response_action_id=action_row.id,
        actor=current_user,
        decision=approval_status,
        previous_incident_status=previous_status,
        new_incident_status=inc.status,
        policy_allowed=decision.policy_allowed,
        policy_reason=decision.reason,
        simulation_mode=decision.simulation_mode,
        reason=payload.reason,
    )
    db.commit()
    db.refresh(action_row)

    return {
        "action_id": action_row.id,
        "incident_id": inc.id,
        "incident_uid": inc.incident_uid,
        "incident_status": inc.status,
        "is_actual_containment": False,
        "policy_allowed": action_row.policy_allowed,
        "policy_reason": action_row.policy_reason,
        "approval_status": action_row.approval_status,
        "execution_status": action_row.execution_status,
        "approved_by": current_user.username if payload.approved else None,
        "expected_outcome": impact_meta["expected_outcome"],
        "potential_impact": impact_meta["potential_impact"],
        "details": enriched_details,
    }


@response_router.get("/history")
def list_response_history(
    limit: int = Query(default=50, ge=1, le=500),
    db: Session = Depends(get_db),
    _current_user: User = Depends(get_current_user),
) -> dict[str, Any]:
    """List historical response decisions, approvals, and simulated executions."""
    rows = (
        db.query(ResponseAction)
        .order_by(ResponseAction.created_at.desc(), ResponseAction.id.desc())
        .limit(limit)
        .all()
    )
    return {
        "count": len(rows),
        "items": [
            {
                "id": act.id,
                "incident_id": act.incident_id,
                "action_type": act.action_type,
                "target_ip": act.target_ip,
                "policy_allowed": act.policy_allowed,
                "policy_reason": act.policy_reason,
                "simulation_mode": act.simulation_mode,
                "requires_approval": act.requires_approval,
                "approval_status": act.approval_status,
                "execution_status": act.execution_status,
                "approved_by_id": act.approved_by_id,
                "approved_by_username": act.approved_by.username if act.approved_by else None,
                "approved_at": act.approved_at.isoformat() if act.approved_at else None,
                "executed_at": act.executed_at.isoformat() if act.executed_at else None,
                "recommendation_rationale": (act.details or {}).get("recommendation_rationale"),
                "expected_outcome": (act.details or {}).get("expected_outcome"),
                "potential_impact": (act.details or {}).get("potential_impact"),
                "recommended_actions": (act.details or {}).get("recommended_actions"),
                "details": act.details,
                "created_at": act.created_at.isoformat(),
            }
            for act in rows
        ],
    }
