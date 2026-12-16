"""Policy enforcement and safety guardrails for autonomous incident response."""

from dataclasses import dataclass
import ipaddress
from typing import Any

from config import get_settings

PROTECTED_HOST_IPS = {"127.0.0.1", "::1", "0.0.0.0"}
DOCUMENTATION_NETWORKS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("2001:db8::/32"),
)
HIGH_IMPACT_ACTIONS = {"simulate_block_ip"}
LOW_IMPACT_ACTIONS = {"alert", "notify_admin", "monitor"}

ACTION_IMPACT_CATALOG: dict[str, dict[str, str]] = {
    "simulate_block_ip": {
        "impact_level": "high",
        "expected_outcome": (
            "Records a simulated inbound deny rule for the target source IP; in live production, "
            "this would drop traffic from that source IP."
        ),
        "potential_impact": (
            "High operational risk if applied live to a shared NAT gateway, proxy, or false-positive source; "
            "requires administrator approval and remains strictly simulated here."
        ),
    },
    "notify_admin": {
        "impact_level": "low",
        "expected_outcome": (
            "Dispatches a simulated SOC administrator escalation alert containing detection, evidence, and risk context."
        ),
        "potential_impact": (
            "Zero network or host disruption; adds an escalation item to the analyst/admin triage queue."
        ),
    },
    "alert": {
        "impact_level": "low",
        "expected_outcome": (
            "Records a simulated security alert in the SOC audit trail for analyst review and correlation."
        ),
        "potential_impact": (
            "Zero network or host disruption; does not actively block ongoing traffic."
        ),
    },
    "monitor": {
        "impact_level": "low",
        "expected_outcome": (
            "Places the source IP and flow pattern under simulated passive observation for repeat activity."
        ),
        "potential_impact": (
            "Zero service disruption; passive monitoring only without containment."
        ),
    },
}

INCIDENT_STATUS_OPEN = "open"
INCIDENT_STATUS_PENDING_APPROVAL = "pending_approval"
INCIDENT_STATUS_SIMULATED_RESPONSE = "simulated_response"
INCIDENT_STATUS_REJECTED = "rejected"
INCIDENT_STATUS_RESOLVED = "resolved"
VALID_INCIDENT_STATUSES = {
    INCIDENT_STATUS_OPEN,
    INCIDENT_STATUS_PENDING_APPROVAL,
    INCIDENT_STATUS_SIMULATED_RESPONSE,
    INCIDENT_STATUS_REJECTED,
    INCIDENT_STATUS_RESOLVED,
}


def derive_incident_status(
    approval_status: str,
    execution_status: str,
    simulation_mode: bool = True,
) -> str:
    """Derive an accurate incident lifecycle status without claiming real containment for simulations."""
    if approval_status == "pending":
        return INCIDENT_STATUS_PENDING_APPROVAL
    if execution_status == "simulated":
        # Simulation mode never performs real network/firewall containment.
        return INCIDENT_STATUS_SIMULATED_RESPONSE
    if approval_status == "rejected":
        return INCIDENT_STATUS_REJECTED
    return INCIDENT_STATUS_OPEN


@dataclass
class PolicyDecision:
    """Result of evaluating a proposed response action against SOC safety policies."""

    action_type: str
    target_ip: str | None
    policy_allowed: bool
    requires_approval: bool
    simulation_mode: bool
    reason: str


def validate_block_target_ip(ip_str: str | None) -> tuple[bool, str]:
    """Validate that a target IP is a syntactically valid, globally routable address."""
    if not ip_str or not str(ip_str).strip():
        return False, "High-impact IP containment requires a valid target_ip."

    cleaned = str(ip_str).strip()
    if cleaned in PROTECTED_HOST_IPS:
        return (
            False,
            f"Blocking protected/loopback address '{cleaned}' is prohibited by SOC availability guardrail policy.",
        )

    try:
        ip_obj = ipaddress.ip_address(cleaned)
    except ValueError:
        return False, f"Target IP '{cleaned}' is not a valid IPv4 or IPv6 address."

    if any(ip_obj in net for net in DOCUMENTATION_NETWORKS):
        return (
            False,
            f"Blocking documentation-range address '{cleaned}' (RFC 5737 / RFC 3849) is prohibited; "
            "only globally routable addresses are eligible.",
        )

    if (
        not ip_obj.is_global
        or ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_unspecified
        or ip_obj.is_reserved
    ):
        return (
            False,
            f"Blocking non-global/protected IP address '{cleaned}' (private, loopback, link-local, "
            "multicast, unspecified, or reserved) is prohibited by SOC safety policy.",
        )

    return True, "Valid globally routable target IP."


def _is_protected_ip(ip_str: str | None) -> bool:
    """Return True if an IP address is missing, invalid, documentation-range, or non-global."""
    is_valid, _ = validate_block_target_ip(ip_str)
    return not is_valid


def recommend_action_for_risk(risk_level: str) -> str:
    """Select default recommended response action based on risk level."""
    normalized = risk_level.strip().lower()
    if normalized in {"critical", "high"}:
        return "simulate_block_ip"
    if normalized == "medium":
        return "notify_admin"
    return "alert"


def get_action_impact_metadata(action_type: str) -> dict[str, str]:
    """Return expected outcome and potential impact metadata for a response action."""
    normalized = action_type.strip().lower()
    return ACTION_IMPACT_CATALOG.get(
        normalized,
        {
            "impact_level": "unknown",
            "expected_outcome": f"Evaluates policy for action '{normalized}' in simulation mode.",
            "potential_impact": "Action is outside the standard safe allowlist and will be blocked by policy.",
        },
    )


def build_context_aware_recommendations(
    *,
    risk_level: str,
    risk_score: float,
    attack_category: str,
    confidence: float,
    target_ip: str | None,
    low_feature_coverage: bool = False,
    historical_events_count: int = 1,
    prior_malicious_count: int = 0,
    ml_ids_conflict: bool = False,
    human_review_required: bool = False,
) -> list[dict[str, Any]]:
    """Recommend primary and secondary response actions with rationale, expected outcome, and impact."""
    normalized_risk = risk_level.strip().lower()
    has_routable_target, target_rejection_reason = validate_block_target_ip(target_ip)
    coverage_caveat = (
        " Note: ML prediction used incomplete telemetry (low feature coverage), so human review is strongly advised."
        if low_feature_coverage
        else ""
    )

    candidates: list[tuple[str, str]] = []
    if ml_ids_conflict:
        candidates.append(
            (
                "notify_admin",
                f"Evidence conflict detected (ML predicted {attack_category} with {confidence:.2%} confidence, "
                f"ML risk {risk_score}/100, while a trusted IDS alert was raised). Human review is required; "
                "automatic containment is withheld."
                + coverage_caveat,
            )
        )
        candidates.append(
            (
                "monitor",
                f"Passive monitoring recommended for {target_ip or 'source'} pending analyst/admin triage of the IDS alert.",
            )
        )
        candidates.append(
            (
                "alert",
                "Preserve conflict audit record distinguishing IDS alert evidence from ML flow prediction.",
            )
        )
    elif normalized_risk in {"critical", "high"} and has_routable_target:
        candidates.append(
            (
                "simulate_block_ip",
                f"Recommended due to {risk_level} risk (score {risk_score}/100) for {attack_category} "
                f"(ML confidence {confidence:.2%}, {historical_events_count} source event(s), "
                f"{prior_malicious_count} prior malicious detection(s)) targeting routable IP {target_ip}."
                + coverage_caveat,
            )
        )
        candidates.append(
            (
                "notify_admin",
                f"Escalation recommended alongside containment review to alert SOC administrators of {risk_level} {attack_category}.",
            )
        )
        candidates.append(
            (
                "monitor",
                f"Continued observation recommended to track whether {target_ip} persists across future flows.",
            )
        )
    elif normalized_risk in {"critical", "high"} and not has_routable_target:
        candidates.append(
            (
                "notify_admin",
                f"Although risk is {risk_level} (score {risk_score}/100) for {attack_category}, "
                f"target IP '{target_ip}' is ineligible for IP blocking ({target_rejection_reason}); "
                "falling back to notify_admin."
                + coverage_caveat,
            )
        )
        candidates.append(
            (
                "alert",
                "Record high-severity audit alert without applying unsafe loopback/unroutable IP blocking.",
            )
        )
    elif normalized_risk == "medium":
        candidates.append(
            (
                "notify_admin",
                f"Recommended for Medium risk (score {risk_score}/100) {attack_category} "
                f"(confidence {confidence:.2%}, {historical_events_count} source event(s)) so analysts can triage without disruptive blocking."
                + coverage_caveat,
            )
        )
        candidates.append(
            (
                "monitor",
                f"Passive monitoring recommended to observe repeat patterns from {target_ip or 'source'}.",
            )
        )
        candidates.append(
            (
                "alert",
                "Low-impact alert logging preserves visibility for correlation.",
            )
        )
    else:
        candidates.append(
            (
                "alert",
                f"Recommended for Low risk (score {risk_score}/100) {attack_category} "
                f"(confidence {confidence:.2%}) to log telemetry safely without unnecessary escalation or disruption."
                + coverage_caveat,
            )
        )
        candidates.append(
            (
                "monitor",
                "Optional passive monitoring to track whether activity escalates.",
            )
        )

    recommendations: list[dict[str, Any]] = []
    for idx, (act, rationale) in enumerate(candidates):
        meta = get_action_impact_metadata(act)
        recommendations.append(
            {
                "action_type": act,
                "priority": "primary" if idx == 0 else "secondary",
                "impact_level": meta["impact_level"],
                "requires_approval": act in HIGH_IMPACT_ACTIONS or (ml_ids_conflict and idx == 0),
                "human_review_required": bool(human_review_required or ml_ids_conflict),
                "rationale": rationale,
                "expected_outcome": meta["expected_outcome"],
                "potential_impact": meta["potential_impact"],
            }
        )
    return recommendations


def evaluate_response_policy(
    action_type: str,
    risk_level: str,
    target_ip: str | None = None,
) -> PolicyDecision:
    """Validate whether a response action is permitted and whether human approval is required."""
    settings = get_settings()
    simulation_mode = bool(settings.response_simulation_mode)
    normalized_action = action_type.strip().lower()
    normalized_risk = risk_level.strip().lower()

    if normalized_action not in (HIGH_IMPACT_ACTIONS | LOW_IMPACT_ACTIONS):
        return PolicyDecision(
            action_type=normalized_action,
            target_ip=target_ip,
            policy_allowed=False,
            requires_approval=True,
            simulation_mode=simulation_mode,
            reason=f"Action '{normalized_action}' is not in the approved safe action allowlist.",
        )

    if normalized_action in HIGH_IMPACT_ACTIONS:
        is_valid_target, target_reason = validate_block_target_ip(target_ip)
        if not is_valid_target:
            return PolicyDecision(
                action_type=normalized_action,
                target_ip=target_ip,
                policy_allowed=False,
                requires_approval=True,
                simulation_mode=simulation_mode,
                reason=target_reason,
            )
        requires_approval = bool(
            settings.require_human_approval_for_high_risk
            or normalized_risk in {"high", "critical"}
        )
        return PolicyDecision(
            action_type=normalized_action,
            target_ip=target_ip,
            policy_allowed=True,
            requires_approval=requires_approval,
            simulation_mode=simulation_mode,
            reason=(
                "Permitted in simulation mode; explicit human approval required before "
                "simulated containment."
                if requires_approval
                else "Permitted in simulation mode."
            ),
        )

    return PolicyDecision(
        action_type=normalized_action,
        target_ip=target_ip,
        policy_allowed=True,
        requires_approval=False,
        simulation_mode=simulation_mode,
        reason="Low-impact alerting/notification action auto-approved by policy.",
    )
