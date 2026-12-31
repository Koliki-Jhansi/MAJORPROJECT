"""Agent 5: Policy-Aware Incident Response Agent with Human-in-the-Loop guardrails."""

from typing import Any

from security.playbooks import get_response_playbook
from security.policies import (
    build_context_aware_recommendations,
    evaluate_response_policy,
    get_action_impact_metadata,
)
from security.response_simulator import execute_simulated_response


class IncidentResponseAgent:
    """Analyses incident context, recommends explainable actions, and safely simulates execution."""

    name = "ResponseAgent"

    def run(
        self,
        event: dict[str, Any],
        risk: dict[str, Any],
        incident_uid: str,
        requested_action: str | None = None,
        approved: bool = False,
        detection: dict[str, Any] | None = None,
        investigation: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Analyze incident context, explain recommendations/impact, enforce policy, and simulate safely."""
        risk_dict = risk if isinstance(risk, dict) else {}
        det_dict = detection if isinstance(detection, dict) else {}
        inv_dict = investigation if isinstance(investigation, dict) else {}

        risk_level = str(risk_dict.get("risk_level", "Low"))
        try:
            risk_score = float(risk_dict.get("risk_score", 0.0) or 0.0)
        except (TypeError, ValueError):
            risk_score = 0.0

        attack_category = str(
            det_dict.get("attack_category")
            or inv_dict.get("inferred_findings", {}).get("attack_category")
            or "Suspicious"
        )
        try:
            confidence = float(det_dict.get("confidence", 0.0) or 0.0)
        except (TypeError, ValueError):
            confidence = 0.0

        low_feature_coverage = bool(
            det_dict.get("low_feature_coverage")
            or risk.get("low_feature_coverage")
            or inv_dict.get("inferred_findings", {}).get("low_feature_coverage", False)
        )
        ml_confidence_reliable = bool(
            risk.get("ml_confidence_reliable")
            if "ml_confidence_reliable" in risk
            else not low_feature_coverage
        )
        ids_evidence = (
            risk.get("ids_evidence")
            if isinstance(risk.get("ids_evidence"), dict)
            else inv_dict.get("evidence", {}).get("ids_rule_evidence")
        )
        ml_ids_conflict = bool(
            risk.get("ml_ids_conflict")
            or inv_dict.get("ml_ids_conflict")
            or inv_dict.get("inferred_findings", {}).get("ml_ids_conflict", False)
        )
        evidence_uncertain = bool(det_dict.get("evidence_status") == "insufficient_or_conflicting")
        uncertainty_reason = det_dict.get("uncertainty_reason")
        human_review_required = bool(
            risk.get("human_review_required")
            or ml_ids_conflict
            or evidence_uncertain
        )
        hist_patterns = inv_dict.get("historical_event_patterns")
        if isinstance(hist_patterns, dict):
            historical_count = int(hist_patterns.get("historical_events_from_source_ip", 1) or 1)
            prior_malicious = int(hist_patterns.get("prior_malicious_detections_for_source_ip", 0) or 0)
        else:
            historical_count = int(inv_dict.get("repeated_pattern_count", 1) or 1)
            prior_malicious = int(inv_dict.get("prior_malicious_count", 0) or 0)

        target_ip = str(event.get("source_ip")) if event.get("source_ip") else None

        recommended_actions = build_context_aware_recommendations(
            risk_level=risk_level,
            risk_score=risk_score,
            attack_category=attack_category,
            confidence=confidence,
            target_ip=target_ip,
            low_feature_coverage=low_feature_coverage,
            historical_events_count=historical_count,
            prior_malicious_count=prior_malicious,
            ml_ids_conflict=ml_ids_conflict,
            human_review_required=human_review_required,
        )
        primary_rec = recommended_actions[0]
        action_type = requested_action or primary_rec["action_type"]

        if requested_action and requested_action.strip().lower() != primary_rec["action_type"]:
            impact_meta = get_action_impact_metadata(action_type)
            rationale = (
                f"Explicitly requested action '{action_type}' evaluated against {risk_level} risk "
                f"(score {risk_score}/100, {attack_category})."
            )
            expected_outcome = impact_meta["expected_outcome"]
            potential_impact = impact_meta["potential_impact"]
        else:
            rationale = primary_rec["rationale"]
            expected_outcome = primary_rec["expected_outcome"]
            potential_impact = primary_rec["potential_impact"]

        decision = evaluate_response_policy(
            action_type=action_type,
            risk_level=risk_level,
            target_ip=target_ip,
        )
        if (ml_ids_conflict or evidence_uncertain) and decision.policy_allowed and not decision.requires_approval:
            decision.requires_approval = True
            reason_tag = (
                "ML/IDS evidence conflict (ml_ids_conflict=True)"
                if ml_ids_conflict
                else (uncertainty_reason or "Insufficient or conflicting detection evidence")
            )
            decision.reason = (
                f"{decision.reason} Automatic response blocked; human review required: {reason_tag}."
            )

        if not decision.policy_allowed:
            approval_status = "rejected_by_policy"
        elif decision.requires_approval and not approved:
            approval_status = "pending"
        elif decision.requires_approval and approved:
            approval_status = "approved"
        else:
            approval_status = "auto_approved"

        sim_result = execute_simulated_response(
            decision=decision,
            incident_uid=incident_uid,
            approved=approved,
        )

        analysis_context = {
            "risk_level": risk_level,
            "risk_score": risk_score,
            "attack_category": attack_category,
            "ml_confidence": confidence,
            "ml_confidence_reliable": ml_confidence_reliable,
            "low_feature_coverage": low_feature_coverage,
            "ml_ids_conflict": ml_ids_conflict,
            "evidence_status": det_dict.get("evidence_status")
            or ("insufficient_or_conflicting" if (ml_ids_conflict or evidence_uncertain) else "sufficient"),
            "uncertainty_reason": uncertainty_reason,
            "human_review_required": human_review_required,
            "ids_evidence": ids_evidence,
            "historical_events_count": historical_count,
            "prior_malicious_count": prior_malicious,
            "target_ip": target_ip,
        }

        playbook = get_response_playbook(
            attack_category=det_dict.get("predicted_label") or attack_category,
            severity=risk_level,
            source_ip=target_ip,
            ml_confidence=confidence,
            is_malicious=det_dict.get("is_malicious"),
            low_feature_coverage=low_feature_coverage,
            ml_ids_conflict=ml_ids_conflict,
        )

        enriched_details = {
            **sim_result,
            "ml_ids_conflict": ml_ids_conflict,
            "evidence_status": det_dict.get("evidence_status")
            or ("insufficient_or_conflicting" if (ml_ids_conflict or evidence_uncertain) else "sufficient"),
            "uncertainty_reason": uncertainty_reason,
            "human_review_required": human_review_required,
            "ml_confidence_reliable": ml_confidence_reliable,
            "ids_evidence": ids_evidence,
            "recommendation_rationale": rationale,
            "expected_outcome": expected_outcome,
            "potential_impact": potential_impact,
            "recommended_actions": recommended_actions,
            "playbook": playbook,
            "analysis_context": analysis_context,
        }

        return {
            "action_type": decision.action_type,
            "target_ip": decision.target_ip,
            "policy_allowed": decision.policy_allowed,
            "policy_reason": decision.reason,
            "simulation_mode": decision.simulation_mode,
            "requires_approval": decision.requires_approval,
            "approval_status": approval_status,
            "execution_status": sim_result["execution_status"],
            "lifecycle_state": sim_result.get("lifecycle_state", sim_result["execution_status"]),
            "recommendation_rationale": rationale,
            "expected_outcome": expected_outcome,
            "potential_impact": potential_impact,
            "recommended_actions": recommended_actions,
            "playbook": playbook,
            "analysis_context": analysis_context,
            "details": enriched_details,
        }
