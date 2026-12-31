"""Plain-English, attack-specific threat explanation builder for classified network events."""

from typing import Any

from database.models import (
    DetectionResult,
    Incident,
    Investigation,
    NetworkEvent,
    ResponseAction,
    RiskAssessment,
)


def derive_threat_status_label(
    incident: Incident | None,
    response_action: ResponseAction | None,
) -> str:
    """Return an accurate human-readable lifecycle status without overstating containment."""
    if response_action is not None:
        exec_status = (response_action.execution_status or "").lower()
        app_status = (response_action.approval_status or "").lower()
        if exec_status in {"simulated", "executed"}:
            return "Simulated (No Real Block)"
        if app_status == "rejected":
            return "Rejected"
        if app_status == "approved":
            return "Approved (Pending Simulation)"
        if response_action.requires_approval or app_status == "pending":
            return "Pending Approval"
        return "Recommended"

    if incident is not None:
        inc_status = (incident.status or "").lower()
        if inc_status == "resolved":
            return "Resolved"
        if inc_status == "rejected":
            return "Rejected"
        if inc_status == "simulated":
            return "Simulated (No Real Block)"
        if inc_status in {"pending_approval", "awaiting_approval"}:
            return "Pending Approval"
        return "Open (Recommended)"

    return "Classified (No Incident)"


def _attack_narrative(
    category: str,
    predicted_label: str,
    src_ip: str,
    dst_ip: str,
    dst_port: int | None,
    protocol: str,
    confidence_pct: str,
    risk_phrase: str,
) -> dict[str, Any]:
    """Generate plain-English overview, explanation, impact, and steps for a predicted category."""
    cat_lower = f"{category} {predicted_label}".lower()
    target_desc = f"{dst_ip} on port {dst_port}" if dst_port is not None else dst_ip

    if "ddos" in cat_lower:
        return {
            "attack_name": f"Distributed Denial of Service (DDoS) — {predicted_label}",
            "short_explanation": (
                "Traffic pattern resembles a coordinated flood of connection requests intended to exhaust server capacity."
            ),
            "what_happened": (
                f"The ML detection model classified {protocol} traffic from {src_ip} toward {target_desc} as "
                f"'{predicted_label}' with {confidence_pct} confidence ({risk_phrase}). This pattern typically "
                "represents a high-volume flood of requests aimed at overwhelming a service."
            ),
            "why_is_it_dangerous": (
                f"Sustained DDoS traffic can consume bandwidth, memory, and CPU resources on {dst_ip}, causing "
                "slowdowns, connection timeouts, or complete service unavailability for legitimate users."
            ),
            "steps": [
                f"Inspect current traffic volume and active connections targeting {target_desc} to confirm whether {src_ip} is flooding the service.",
                f"Verify the ownership of {src_ip} before applying any filter, as shared gateways or load balancers can mimic high-volume sources.",
                "Review perimeter firewall and load-balancer logs for rapid connection spikes or half-open sessions.",
                f"Coordinate with network administrators to apply rate limiting or traffic filtering for {src_ip} only after confirming abusive volume.",
                f"Monitor response times, error rates, and CPU utilization on {dst_ip} to verify service stability.",
            ],
            "how_it_helps": (
                f"Verifying traffic logs before applying rate limits protects {dst_ip} from resource exhaustion while avoiding accidental disruption to legitimate users."
            ),
        }

    if "dos" in cat_lower:
        return {
            "attack_name": f"Denial of Service (DoS) — {predicted_label}",
            "short_explanation": (
                "Traffic pattern resembles single-source resource exhaustion aimed at tying up server connections."
            ),
            "what_happened": (
                f"The ML detection model classified {protocol} traffic from {src_ip} to {target_desc} as "
                f"'{predicted_label}' with {confidence_pct} confidence ({risk_phrase}). DoS patterns often hold "
                "connections open or send repeated heavy requests from one source."
            ),
            "why_is_it_dangerous": (
                f"Even a single sender can exhaust worker threads or connection pools on {dst_ip}, making the application "
                "unresponsive to normal users."
            ),
            "steps": [
                f"Check active connections from {src_ip} to {target_desc} to see whether connections are held open abnormally long.",
                f"Confirm whether {src_ip} belongs to an internal monitoring tool, load test, or scheduled job.",
                "Review web server and firewall timeout logs for connection-limit warnings.",
                f"Tighten per-source connection limits and idle timeouts, and filter {src_ip} if abuse is confirmed.",
                f"Verify memory, CPU, and availability metrics on {dst_ip} return to normal.",
            ],
            "how_it_helps": (
                "Enforcing per-source connection limits prevents a single host from monopolizing server resources."
            ),
        }

    if "brute" in cat_lower or "patator" in cat_lower:
        return {
            "attack_name": f"Brute-Force Login Attempt — {predicted_label}",
            "short_explanation": (
                "Traffic pattern resembles repeated automated attempts to guess account credentials."
            ),
            "what_happened": (
                f"The ML detection model classified {protocol} traffic from {src_ip} to {target_desc} as "
                f"'{predicted_label}' with {confidence_pct} confidence ({risk_phrase}). This suggests repeated "
                "login or authentication attempts."
            ),
            "why_is_it_dangerous": (
                "If an attacker guesses a weak or reused password, they can gain unauthorized access to accounts, "
                "exfiltrate data, or modify system configuration."
            ),
            "steps": [
                f"Review authentication and login logs on {dst_ip} for repeated failed sign-in attempts from {src_ip}.",
                "Verify whether any login from that source succeeded after prior failures.",
                f"Confirm whether {src_ip} is an authorized user, VPN, or service with misconfigured credentials.",
                "Enforce account lockout thresholds, login rate limiting, and multi-factor authentication (MFA).",
                "Reset credentials for any heavily targeted or suspiciously accessed accounts.",
            ],
            "how_it_helps": (
                "Checking authentication logs and enforcing rate limits and MFA blocks automated password guessing."
            ),
        }

    if "web" in cat_lower or "sql" in cat_lower or "xss" in cat_lower:
        return {
            "attack_name": f"Web Application Attack — {predicted_label}",
            "short_explanation": (
                "Traffic pattern resembles malicious web requests targeting application inputs or endpoints."
            ),
            "what_happened": (
                f"The ML detection model classified {protocol} traffic from {src_ip} targeting {target_desc} as "
                f"'{predicted_label}' with {confidence_pct} confidence ({risk_phrase}). Web attacks attempt to "
                "exploit vulnerabilities such as SQL injection or cross-site scripting (XSS)."
            ),
            "why_is_it_dangerous": (
                "Successful web exploitation can expose sensitive database records, hijack user sessions, or allow "
                "unauthorized actions inside the web application."
            ),
            "steps": [
                f"Inspect web server and reverse-proxy access logs for requests from {src_ip} to {target_desc} containing suspicious payloads.",
                "Identify the targeted URL or API endpoint and verify whether input validation is enforced.",
                "Check application and database error logs for unexpected exceptions or unauthorized queries.",
                "Tighten Web Application Firewall (WAF) rules and ensure parameterized queries and output encoding are used.",
                f"Continue monitoring requests from {src_ip} to confirm follow-up attempts are blocked.",
            ],
            "how_it_helps": (
                "Reviewing web logs and strengthening input validation closes the application weakness and protects user data."
            ),
        }

    if "scan" in cat_lower or "recon" in cat_lower:
        return {
            "attack_name": f"Port Scan / Reconnaissance — {predicted_label}",
            "short_explanation": (
                "Traffic pattern resembles network probing to discover open ports and listening services."
            ),
            "what_happened": (
                f"The ML detection model classified {protocol} traffic from {src_ip} toward {target_desc} as "
                f"'{predicted_label}' with {confidence_pct} confidence ({risk_phrase})."
            ),
            "why_is_it_dangerous": (
                "While scanning alone does not compromise a host, attackers use reconnaissance to locate exposed "
                "or unpatched services for follow-up exploitation."
            ),
            "steps": [
                f"Review firewall logs to see which ports {src_ip} probed on {dst_ip} and whether any responded.",
                f"Verify whether {src_ip} is an authorized vulnerability scanner or IT monitoring host.",
                f"Close or restrict any unnecessary listening ports on {dst_ip}.",
                "Monitor for follow-up exploitation or login attempts from the same source.",
            ],
            "how_it_helps": (
                "Minimizing exposed ports reduces the attack surface and prevents early probing from escalating."
            ),
        }

    if "bot" in cat_lower:
        return {
            "attack_name": f"Suspected Botnet Activity — {predicted_label}",
            "short_explanation": (
                "Traffic pattern resembles automated command-and-control or botnet communication."
            ),
            "what_happened": (
                f"The ML detection model classified {protocol} traffic between {src_ip} and {target_desc} as "
                f"'{predicted_label}' with {confidence_pct} confidence ({risk_phrase})."
            ),
            "why_is_it_dangerous": (
                "A host infected with botnet malware can be remotely controlled to steal data, spread laterally, "
                "or participate in external attacks."
            ),
            "steps": [
                f"Check whether {src_ip} or {dst_ip} is an internal host making periodic automated connections.",
                "Inspect DNS and web-proxy logs for lookups to unfamiliar or suspicious external domains.",
                "Run an endpoint malware scan on the internal host to check for unauthorized processes.",
                "Isolate the host from the network if active malware infection is confirmed.",
            ],
            "how_it_helps": (
                "Identifying and isolating an infected endpoint stops automated remote control and lateral movement."
            ),
        }

    if "heartbleed" in cat_lower or "infiltrat" in cat_lower or "exploit" in cat_lower:
        return {
            "attack_name": f"Suspected Intrusion / Exploit — {predicted_label}",
            "short_explanation": (
                "Traffic pattern resembles an attempt to exploit a software vulnerability or infiltrate a host."
            ),
            "what_happened": (
                f"The ML detection model classified {protocol} traffic between {src_ip} and {target_desc} as "
                f"'{predicted_label}' with {confidence_pct} confidence ({risk_phrase})."
            ),
            "why_is_it_dangerous": (
                "Successful exploitation can leak sensitive memory contents or grant attackers unauthorized access inside the network."
            ),
            "steps": [
                f"Inspect firewall, TLS/service, and system logs on {dst_ip} around the alert timestamp for errors or unusual sessions from {src_ip}.",
                "Verify that the service listening on the targeted port is patched against known vulnerabilities.",
                "Check the host for unexpected processes, scheduled tasks, or new accounts.",
                "Apply security patches and rotate potentially exposed keys or credentials if compromise is suspected.",
            ],
            "how_it_helps": (
                "Patching vulnerable services and auditing host logs prevents unauthorized access and data exposure."
            ),
        }

    return {
        "attack_name": f"Suspicious Network Activity — {predicted_label}",
        "short_explanation": (
            f"Traffic pattern was classified by the ML model under category '{category}'."
        ),
        "what_happened": (
            f"The ML detection model classified {protocol} traffic from {src_ip} toward {target_desc} as "
            f"'{predicted_label}' with {confidence_pct} confidence ({risk_phrase})."
        ),
        "why_is_it_dangerous": (
            "Unusual or potentially malicious traffic may indicate probing, misconfiguration, or an attempt to disrupt or access systems."
        ),
        "steps": [
            f"Review firewall and server logs for connections between {src_ip} and {target_desc}.",
            f"Verify whether {src_ip} is an authorized user, partner, or internal service.",
            f"Check {dst_ip} for unexpected errors, failed logins, or abnormal resource usage.",
            "Continue monitoring for repeated activity before applying blocking rules.",
        ],
        "how_it_helps": (
            "Validating surrounding logs provides the context needed to respond safely without disrupting legitimate operations."
        ),
    }


def _extract_risk_factors(risk_assessment: RiskAssessment | None) -> list[dict[str, Any]]:
    """Build readable risk factor entries from persisted score_breakdown without inventing weights."""
    if risk_assessment is None or not isinstance(risk_assessment.score_breakdown, dict):
        return []
    bd = risk_assessment.score_breakdown
    factors: list[dict[str, Any]] = []
    label_map = [
        ("ml_confidence_score", "ML Confidence Contribution"),
        ("confidence_component", "ML Confidence Contribution"),
        ("attack_severity_score", "Attack Category Severity"),
        ("severity_component", "Attack Category Severity"),
        ("historical_frequency_score", "Historical Pattern Contribution"),
        ("history_component", "Historical Pattern Contribution"),
        ("investigation_bonus", "Investigation Evidence Factor"),
    ]
    seen_labels: set[str] = set()
    for key, display_label in label_map:
        if key in bd and bd[key] is not None and display_label not in seen_labels:
            seen_labels.add(display_label)
            factors.append({"label": display_label, "value": bd[key]})

    if not factors:
        for k, v in bd.items():
            if isinstance(v, (int, float, str, bool)) and k not in {
                "populated_feature_count",
                "total_feature_count",
                "feature_coverage_percentage",
                "low_feature_coverage",
            }:
                factors.append({"label": str(k).replace("_", " ").title(), "value": v})
    return factors[:8]


def build_threat_explanation(
    *,
    event: NetworkEvent,
    detection: DetectionResult,
    investigation: Investigation | None,
    risk_assessment: RiskAssessment | None,
    incident: Incident | None,
    response_action: ResponseAction | None,
    coverage: dict[str, Any],
) -> dict[str, Any]:
    """Assemble the complete 11-section plain-English threat explanation from persisted records."""
    src_ip = (event.source_ip or "").strip() or "Unavailable"
    dst_ip = (event.destination_ip or "").strip() or "Unavailable"
    protocol = str(event.protocol or "network").upper()
    category = str(detection.attack_category or detection.predicted_label or "Suspicious Activity").strip()
    predicted_label = str(detection.predicted_label or category).strip()
    confidence_pct = f"{float(detection.confidence) * 100:.1f}%" if detection.confidence is not None else "unknown"

    severity = (
        risk_assessment.risk_level
        if risk_assessment and risk_assessment.risk_level
        else (incident.severity if incident and incident.severity else "Unassessed")
    )
    risk_score = float(risk_assessment.risk_score) if (risk_assessment and risk_assessment.risk_score is not None) else None
    risk_phrase = f"{severity} risk (score {risk_score}/100)" if risk_score is not None else f"{severity} risk"

    narrative = _attack_narrative(
        category=category,
        predicted_label=predicted_label,
        src_ip=src_ip,
        dst_ip=dst_ip,
        dst_port=event.destination_port,
        protocol=protocol,
        confidence_pct=confidence_pct,
        risk_phrase=risk_phrase,
    )

    # Detection evidence from persisted raw_features + Investigation
    raw_features = event.raw_features if isinstance(event.raw_features, dict) else {}
    available_features_preview = [
        {"name": str(k), "value": v}
        for k, v in list(raw_features.items())[:16]
        if v is not None and v != ""
    ]

    inv_evidence = investigation.evidence if (investigation and isinstance(investigation.evidence, dict)) else {}
    observed_evidence = inv_evidence.get("observed_evidence")
    inferred_findings = inv_evidence.get("inferred_findings")
    historical_patterns = inv_evidence.get("historical_patterns")

    missing_items: list[str] = []
    if investigation and isinstance(investigation.unavailable_data, list):
        missing_items.extend(str(item) for item in investigation.unavailable_data if item)
    missing_ml_features = coverage.get("missing_features") or []

    # Recommended response + response status
    status_label = derive_threat_status_label(incident, response_action)
    if response_action is not None:
        resp_summary = (
            f"Recommended action '{response_action.action_type}' — current status: {status_label}. "
            f"Simulation mode is {'enabled' if response_action.simulation_mode else 'disabled'}; "
            "no real firewall rules or operating-system blocks have been applied."
        )
    elif incident is not None:
        resp_summary = f"Incident {incident.incident_uid} is '{incident.status}' with no response action executed."
    else:
        resp_summary = "No incident or response action has been recorded for this event yet."

    observations: list[str] = [
        "This classification is an automated machine-learning prediction based on network flow statistics, not an independently verified attack. Always confirm with server, firewall, or authentication logs before taking action.",
        "No real firewall blocking, IP blocking, or operating-system changes are performed by Threat Detection.",
    ]
    cov_pct = coverage.get("feature_coverage_percentage")
    pop_cnt = coverage.get("populated_feature_count")
    tot_cnt = coverage.get("total_feature_count")
    if cov_pct is not None and cov_pct < 100.0:
        observations.append(
            f"Incomplete telemetry: {pop_cnt} of {tot_cnt} expected ML features were available ({cov_pct}% coverage)."
            + (" Feature coverage is below 50%, so ML confidence may be unreliable." if cov_pct < 50.0 else "")
        )
    if investigation is None:
        observations.append("No Investigation agent record is attached to this event yet.")
    if risk_assessment is None:
        observations.append("No Risk Assessment record is attached to this event yet.")

    return {
        "event_id": event.id,
        "detection_id": detection.id,
        "threat_overview": {
            "attack_name": narrative["attack_name"],
            "attack_category": category,
            "short_explanation": narrative["short_explanation"],
        },
        "what_happened": narrative["what_happened"],
        "source_and_destination": {
            "source_ip": src_ip,
            "source_port": event.source_port,
            "destination_ip": dst_ip,
            "destination_port": event.destination_port,
            "protocol": protocol,
            "event_timestamp": event.event_timestamp.isoformat() if event.event_timestamp else None,
            "source_type": event.source_type,
        },
        "severity": severity,
        "risk_assessment": {
            "risk_score": risk_score,
            "risk_level": severity,
            "explanation": risk_assessment.explanation if risk_assessment else "Risk assessment not recorded for this event.",
            "factors": _extract_risk_factors(risk_assessment),
        },
        "ml_detection_result": {
            "predicted_class": predicted_label,
            "attack_category": category,
            "confidence": float(detection.confidence) if detection.confidence is not None else None,
            "model_name": detection.model_name,
            "model_version": detection.model_version,
            "inference_time_ms": detection.inference_time_ms,
            "detected_at": detection.created_at.isoformat() if detection.created_at else None,
        },
        "detection_evidence": {
            "populated_feature_count": pop_cnt,
            "total_feature_count": tot_cnt,
            "feature_coverage_percentage": cov_pct,
            "available_features_preview": available_features_preview,
            "investigation_summary": investigation.summary if investigation else None,
            "observed_evidence": observed_evidence,
            "inferred_findings": inferred_findings,
            "historical_evidence": {
                "repeated_pattern_count": investigation.repeated_pattern_count if investigation else None,
                "patterns": historical_patterns,
            },
            "missing_information": missing_items,
            "missing_ml_features_count": len(missing_ml_features),
            "missing_ml_features_preview": missing_ml_features[:12],
        },
        "why_is_it_dangerous": narrative["why_is_it_dangerous"],
        "recommended_response": {
            "steps": narrative["steps"],
            "how_it_helps": narrative["how_it_helps"],
            "suggested_action": response_action.action_type if response_action else None,
            "policy_reason": response_action.policy_reason if response_action else None,
        },
        "response_status": {
            "status_label": status_label,
            "incident_id": incident.id if incident else None,
            "incident_uid": incident.incident_uid if incident else None,
            "incident_status": incident.status if incident else None,
            "action_type": response_action.action_type if response_action else None,
            "approval_status": response_action.approval_status if response_action else None,
            "execution_status": response_action.execution_status if response_action else None,
            "simulation_mode": response_action.simulation_mode if response_action else True,
            "summary": resp_summary,
        },
        "important_observations": observations,
    }


def _clean_ip(value: str | None) -> str:
    """Return 'Not Available' for missing or placeholder 0.0.0.0 addresses."""
    text = (value or "").strip()
    if not text or text.lower() in {"0.0.0.0", "::", "nan", "none", "null"}:
        return "Not Available"
    return text


def build_response_guide(
    *,
    event: NetworkEvent,
    detection: DetectionResult | None,
    investigation: Investigation | None,
    risk_assessment: RiskAssessment | None,
    coverage: dict[str, Any],
) -> dict[str, Any]:
    """Build the 6-section plain-English Incident Response guide for an existing event."""
    src_ip = _clean_ip(event.source_ip)
    dst_ip = _clean_ip(event.destination_ip)
    protocol = str(event.protocol or "Not Available").upper() if event.protocol else "Not Available"

    if detection is None:
        return {
            "record_source": "database",
            "is_benign": False,
            "attack_information": {
                "attack_name": "Unevaluated Network Event",
                "predicted_category": "Not Yet Evaluated",
                "event_id": event.id,
                "source_ip": src_ip,
                "destination_ip": dst_ip,
                "source_port": event.source_port,
                "destination_port": event.destination_port,
                "protocol": protocol,
                "severity": "Unassessed",
                "risk_score": None,
                "ml_confidence": None,
            },
            "what_happened": (
                f"Event #{event.id} has been ingested into the system, but it has not been evaluated by the ML "
                "detection pipeline yet."
            ),
            "why_is_it_dangerous": (
                "Because this event has not been classified yet, there is no evidence of a threat or impact at this stage."
            ),
            "what_should_we_do": [
                "Open Network Monitoring and run 'Evaluate Unevaluated Events' if this event has enough network features.",
                "If feature coverage is insufficient, review the original source logs directly before taking any action.",
            ],
            "how_will_this_help": (
                "Evaluating the event or checking source logs ensures you only respond to verified or properly classified activity."
            ),
            "important_observations": [
                "No ML classification, investigation, or risk assessment exists for this event yet.",
                "No automatic firewall blocking or system changes have been performed.",
            ],
        }

    if not detection.is_malicious:
        confidence_pct = (
            f"{float(detection.confidence) * 100:.1f}%"
            if detection.confidence is not None
            else "unknown"
        )
        return {
            "record_source": "database",
            "is_benign": True,
            "attack_information": {
                "attack_name": f"Benign Traffic ({detection.predicted_label or 'BENIGN'})",
                "predicted_category": detection.attack_category or "Benign",
                "event_id": event.id,
                "source_ip": src_ip,
                "destination_ip": dst_ip,
                "source_port": event.source_port,
                "destination_port": event.destination_port,
                "protocol": protocol,
                "severity": "None",
                "risk_score": 0.0,
                "ml_confidence": float(detection.confidence) if detection.confidence is not None else None,
            },
            "what_happened": (
                f"The ML detection model classified Event #{event.id} ({protocol} traffic from {src_ip} to {dst_ip}) "
                f"as normal benign traffic ('{detection.predicted_label}') with {confidence_pct} confidence."
            ),
            "why_is_it_dangerous": (
                "No malicious threat or attack impact is indicated by this classification. Containment actions are "
                "not recommended for benign traffic."
            ),
            "what_should_we_do": [
                "No incident containment or IP blocking is needed based on this benign classification.",
                "Only review local firewall or application logs if separate security alerts or user reports point to an issue.",
            ],
            "how_will_this_help": (
                "Avoiding unnecessary containment on benign traffic prevents accidental disruption to normal users and services."
            ),
            "important_observations": [
                "This benign result is an automated ML classification; if an external IDS alert also flagged this traffic, verify those logs separately.",
                "No firewall rules or system changes have been applied.",
            ],
        }

    category = str(detection.attack_category or detection.predicted_label or "Suspicious Activity").strip()
    predicted_label = str(detection.predicted_label or category).strip()
    confidence_pct = (
        f"{float(detection.confidence) * 100:.1f}%"
        if detection.confidence is not None
        else "unknown"
    )
    severity = (
        risk_assessment.risk_level
        if risk_assessment and risk_assessment.risk_level
        else "Unassessed"
    )
    risk_score = (
        float(risk_assessment.risk_score)
        if risk_assessment and risk_assessment.risk_score is not None
        else None
    )
    risk_phrase = f"{severity} risk (score {risk_score:.1f}/100)" if risk_score is not None else f"{severity} risk"

    narrative = _attack_narrative(
        category=category,
        predicted_label=predicted_label,
        src_ip=src_ip,
        dst_ip=dst_ip,
        dst_port=event.destination_port,
        protocol=protocol,
        confidence_pct=confidence_pct,
        risk_phrase=risk_phrase,
    )

    observations: list[str] = [
        "These steps are guidance only; no automatic IP blocking, firewall changes, or OS containment commands have been executed.",
        "The ML classification is a statistical prediction, not an independently confirmed attack. Verify with server or firewall logs before blocking traffic.",
    ]
    if src_ip == "Not Available" or dst_ip == "Not Available":
        observations.append(
            "Source or destination IP information was not present in the original ingested data and is marked as Not Available."
        )
    cov_pct = coverage.get("feature_coverage_percentage")
    pop_cnt = coverage.get("populated_feature_count")
    tot_cnt = coverage.get("total_feature_count")
    if cov_pct is not None and cov_pct < 100.0:
        observations.append(
            f"Incomplete network features: {pop_cnt} of {tot_cnt} expected ML features were available ({cov_pct}% coverage)."
            + (" Feature coverage is below 50%, increasing prediction uncertainty." if cov_pct < 50.0 else "")
        )
    if investigation is None:
        observations.append("No investigation evidence record is attached to this event yet.")
    elif investigation.unavailable_data:
        observations.append(
            "Unavailable evidence noted during investigation: "
            + ", ".join(str(x) for x in investigation.unavailable_data[:6])
            + "."
        )

    return {
        "record_source": "database",
        "is_benign": False,
        "attack_information": {
            "attack_name": narrative["attack_name"],
            "predicted_label": predicted_label,
            "predicted_category": category,
            "is_malicious": True,
            "event_id": event.id,
            "source_ip": src_ip,
            "destination_ip": dst_ip,
            "source_port": event.source_port,
            "destination_port": event.destination_port,
            "protocol": protocol,
            "severity": severity,
            "risk_score": risk_score,
            "ml_confidence": float(detection.confidence) if detection.confidence is not None else None,
        },
        "what_happened": narrative["what_happened"],
        "why_is_it_dangerous": narrative["why_is_it_dangerous"],
        "what_should_we_do": narrative["steps"],
        "how_will_this_help": narrative["how_it_helps"],
        "important_observations": observations,
    }


def build_manual_detection_response_guide(
    *,
    prediction: dict[str, Any],
    risk_result: dict[str, Any],
    source_ip: str | None = None,
    destination_ip: str | None = None,
    protocol: str | None = None,
    destination_port: int | None = None,
) -> dict[str, Any]:
    """Build a stateless plain-English response guide from a real XGBoost + RiskAgent run."""
    src_ip = _clean_ip(source_ip)
    dst_ip = _clean_ip(destination_ip)
    proto = str(protocol or "Not Available").strip().upper() if protocol else "Not Available"

    predicted_label = str(prediction.get("predicted_label") or "Unknown").strip()
    category = str(prediction.get("attack_category") or predicted_label).strip()
    is_malicious = bool(prediction.get("is_malicious"))
    confidence = prediction.get("confidence")
    confidence_pct = f"{float(confidence) * 100:.1f}%" if confidence is not None else "unknown"

    if not is_malicious:
        return {
            "record_source": "manual_detection",
            "is_benign": True,
            "attack_information": {
                "attack_name": f"Benign Traffic ({predicted_label})",
                "predicted_label": predicted_label,
                "predicted_category": category,
                "is_malicious": False,
                "event_id": None,
                "event_reference": "Manual Detection Test (Not Persisted)",
                "source_ip": src_ip,
                "destination_ip": dst_ip,
                "source_port": None,
                "destination_port": destination_port,
                "protocol": proto,
                "severity": "None",
                "risk_score": 0.0,
                "ml_confidence": float(confidence) if confidence is not None else None,
            },
            "what_happened": (
                f"The trained XGBoost model evaluated the submitted 77-feature network flow ({proto}, "
                f"{src_ip} to {dst_ip}) and classified it as normal benign traffic ('{predicted_label}') "
                f"with {confidence_pct} confidence."
            ),
            "why_is_it_dangerous": (
                "No malicious threat or attack impact is indicated by this classification. Containment actions are "
                "not recommended for benign traffic."
            ),
            "what_should_we_do": [
                "No incident containment or IP blocking is needed based on this benign classification.",
                "Only review local firewall or application logs if separate security alerts suggest an issue.",
            ],
            "how_will_this_help": (
                "Avoiding unnecessary containment on normal traffic prevents accidental disruption to legitimate users and services."
            ),
            "important_observations": [
                "This classification was produced by running the trained 77-feature XGBoost model on manual input and was not saved to the database.",
                "No firewall rules or system changes have been applied.",
            ],
        }

    severity = str(risk_result.get("risk_level") or "Unassessed").strip()
    risk_score = (
        float(risk_result["risk_score"])
        if risk_result.get("risk_score") is not None
        else None
    )
    risk_phrase = f"{severity} risk (score {risk_score:.1f}/100)" if risk_score is not None else f"{severity} risk"

    narrative = _attack_narrative(
        category=category,
        predicted_label=predicted_label,
        src_ip=src_ip,
        dst_ip=dst_ip,
        dst_port=destination_port,
        protocol=proto,
        confidence_pct=confidence_pct,
        risk_phrase=risk_phrase,
    )
    observations = [
        "This classification was produced by running the trained 77-feature XGBoost model on manual input and was not saved to the database.",
        "The ML classification is a statistical prediction, not an independently verified attack. Verify with server or firewall logs before taking action.",
        "These steps are guidance only; no automatic IP blocking, firewall changes, or OS containment commands have been executed.",
    ]
    if src_ip == "Not Available" or dst_ip == "Not Available":
        observations.append("Source or destination IP was not provided and is shown as Not Available.")

    return {
        "record_source": "manual_detection",
        "is_benign": False,
        "attack_information": {
            "attack_name": narrative["attack_name"],
            "predicted_label": predicted_label,
            "predicted_category": category,
            "is_malicious": True,
            "event_id": None,
            "event_reference": "Manual Detection Test (Not Persisted)",
            "source_ip": src_ip,
            "destination_ip": dst_ip,
            "source_port": None,
            "destination_port": destination_port,
            "protocol": proto,
            "severity": severity,
            "risk_score": risk_score,
            "ml_confidence": float(confidence) if confidence is not None else None,
        },
        "what_happened": narrative["what_happened"],
        "why_is_it_dangerous": narrative["why_is_it_dangerous"],
        "what_should_we_do": narrative["steps"],
        "how_will_this_help": narrative["how_it_helps"],
        "important_observations": observations,
    }


def build_manual_response_guide(
    *,
    attack_category: str,
    source_ip: str | None = None,
    destination_ip: str | None = None,
    protocol: str | None = None,
    destination_port: int | None = None,
    severity: str | None = None,
    notes: str | None = None,
) -> dict[str, Any]:
    """Build a stateless plain-English response guide from user-provided event details."""
    clean_cat = (attack_category or "Suspicious Activity").strip()
    src_ip = _clean_ip(source_ip)
    dst_ip = _clean_ip(destination_ip)
    proto = str(protocol or "Not Available").strip().upper() if protocol else "Not Available"
    sev = (severity or "Unassessed").strip()

    if clean_cat.lower() in {"benign", "normal"}:
        return {
            "record_source": "manual_input",
            "is_benign": True,
            "attack_information": {
                "attack_name": "Benign Traffic (User-Provided)",
                "predicted_category": "Benign",
                "event_id": None,
                "source_ip": src_ip,
                "destination_ip": dst_ip,
                "source_port": None,
                "destination_port": destination_port,
                "protocol": proto,
                "severity": "Low",
                "risk_score": None,
                "ml_confidence": None,
            },
            "what_happened": (
                f"You entered event details for {proto} traffic from {src_ip} to {dst_ip} marked as Benign."
            ),
            "why_is_it_dangerous": (
                "Benign activity does not indicate an attack, so containment or blocking is not recommended."
            ),
            "what_should_we_do": [
                "No containment or firewall blocking is required for benign traffic.",
                "Check local logs only if other alerts or user reports suggest abnormal behavior.",
            ],
            "how_will_this_help": (
                "Avoiding unnecessary containment keeps normal network services running smoothly."
            ),
            "important_observations": [
                "This guide is based on user-provided event details rather than a verified database record.",
                "No automatic firewall blocking or system changes have been performed.",
            ],
        }

    narrative = _attack_narrative(
        category=clean_cat,
        predicted_label=clean_cat,
        src_ip=src_ip,
        dst_ip=dst_ip,
        dst_port=destination_port,
        protocol=proto,
        confidence_pct="user-provided",
        risk_phrase=f"{sev} severity (user-provided)",
    )
    observations = [
        "This guide is based on user-provided event details rather than a verified database record.",
        "These steps are guidance only; no automatic IP blocking, firewall changes, or OS containment commands have been executed.",
    ]
    if src_ip == "Not Available" or dst_ip == "Not Available":
        observations.append("Source or destination IP was not provided and is shown as Not Available.")
    if notes and notes.strip():
        observations.append(f"User-provided context: {notes.strip()}")

    return {
        "record_source": "manual_input",
        "is_benign": False,
        "attack_information": {
            "attack_name": narrative["attack_name"],
            "predicted_category": clean_cat,
            "event_id": None,
            "source_ip": src_ip,
            "destination_ip": dst_ip,
            "source_port": None,
            "destination_port": destination_port,
            "protocol": proto,
            "severity": sev,
            "risk_score": None,
            "ml_confidence": None,
        },
        "what_happened": narrative["what_happened"],
        "why_is_it_dangerous": narrative["why_is_it_dangerous"],
        "what_should_we_do": narrative["steps"],
        "how_will_this_help": narrative["how_it_helps"],
        "important_observations": observations,
    }
