"""Safe incident response simulator (never modifies real OS firewalls or external hosts)."""

from datetime import datetime, timezone
from typing import Any

from security.policies import PolicyDecision


def execute_simulated_response(
    decision: PolicyDecision,
    incident_uid: str,
    approved: bool = False,
) -> dict[str, Any]:
    """Execute a safe simulated response action when policy and approval constraints pass."""
    now_iso = datetime.now(timezone.utc).isoformat()

    if not decision.policy_allowed:
        return {
            "executed": False,
            "execution_status": "skipped",
            "lifecycle_state": "rejected_by_policy",
            "simulation_mode": decision.simulation_mode,
            "is_actual_containment": False,
            "host_firewall_modified": False,
            "external_systems_modified": False,
            "containment_state": "not_executed",
            "timestamp": now_iso,
            "message": f"Blocked by policy: {decision.reason}",
            "outcome_summary": "No action executed because policy guardrails blocked the request.",
            "simulated_command": None,
            "verification": {
                "verification_outcome": "verification_blocked",
                "attack_stopped": False,
                "simulation_mode_enforced": True,
                "os_firewall_untouched": True,
                "policy_allowlist_checked": True,
                "human_approval_verified": False,
                "verified_at": now_iso,
                "verification_summary": "Policy check denied execution; host and network state unchanged.",
            },
        }

    if decision.requires_approval and not approved:
        return {
            "executed": False,
            "execution_status": "pending",
            "lifecycle_state": "pending",
            "simulation_mode": decision.simulation_mode,
            "is_actual_containment": False,
            "host_firewall_modified": False,
            "external_systems_modified": False,
            "containment_state": "pending_approval",
            "timestamp": now_iso,
            "message": "Awaiting explicit human analyst approval before simulated execution.",
            "outcome_summary": "Action queued for authorized human approval; no simulated or live containment executed.",
            "simulated_command": None,
            "verification": {
                "verification_outcome": "verification_pending",
                "attack_stopped": False,
                "simulation_mode_enforced": True,
                "os_firewall_untouched": True,
                "policy_allowlist_checked": True,
                "human_approval_verified": False,
                "verified_at": now_iso,
                "verification_summary": "Pending authorized human approval; host and network state unchanged.",
            },
        }

    verification = {
        "verification_outcome": "verified_simulation",
        "attack_stopped": False,
        "simulation_mode_enforced": True,
        "os_firewall_untouched": True,
        "policy_allowlist_checked": True,
        "human_approval_verified": bool(approved) if decision.requires_approval else True,
        "verified_at": now_iso,
        "verification_summary": (
            "Verified simulation-only execution: command recorded for audit/research without modifying OS firewall or network routing. Does not claim attack was stopped."
        ),
    }

    if decision.action_type == "simulate_block_ip":
        simulated_rule = f"[SIMULATED] DENY INBOUND FROM {decision.target_ip} (incident={incident_uid})"
        return {
            "executed": True,
            "execution_status": "simulated",
            "lifecycle_state": "simulated_success",
            "simulation_mode": True,
            "is_actual_containment": False,
            "host_firewall_modified": False,
            "external_systems_modified": False,
            "containment_state": "simulated_only",
            "timestamp": now_iso,
            "message": f"Simulated firewall block recorded for {decision.target_ip}. No live host rules modified.",
            "outcome_summary": (
                f"Simulated containment logged for {decision.target_ip}; actual network traffic is NOT blocked."
            ),
            "simulated_command": simulated_rule,
            "verification": verification,
        }

    if decision.action_type == "notify_admin":
        return {
            "executed": True,
            "execution_status": "simulated",
            "lifecycle_state": "simulated_success",
            "simulation_mode": True,
            "is_actual_containment": False,
            "host_firewall_modified": False,
            "external_systems_modified": False,
            "containment_state": "simulated_only",
            "timestamp": now_iso,
            "message": f"Simulated SOC administrator notification dispatched for {incident_uid}.",
            "outcome_summary": (
                f"Simulated notification logged for {incident_uid}; no external paging/email system modified."
            ),
            "simulated_command": f"[SIMULATED] NOTIFY SOC_ADMIN INCIDENT={incident_uid}",
            "verification": verification,
        }

    return {
        "executed": True,
        "execution_status": "simulated",
        "lifecycle_state": "simulated_success",
        "simulation_mode": True,
        "is_actual_containment": False,
        "host_firewall_modified": False,
        "external_systems_modified": False,
        "containment_state": "simulated_only",
        "timestamp": now_iso,
        "message": f"Simulated security alert recorded for {incident_uid} ({decision.action_type}).",
        "outcome_summary": (
            f"Simulated {decision.action_type} logged for {incident_uid}; no live enforcement applied."
        ),
        "simulated_command": f"[SIMULATED] LOG_ALERT INCIDENT={incident_uid}",
        "verification": verification,
    }
