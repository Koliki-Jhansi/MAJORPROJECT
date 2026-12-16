"""Agent 6: Explainable Reporting and Feedback Recording Agent."""

from datetime import datetime, timezone
from typing import Any


class ReportingLearningAgent:
    """Compiles complete explainable incident reports and captures analyst feedback."""

    name = "ReportingAgent"

    def run(
        self,
        incident_uid: str,
        event: dict[str, Any],
        detection: dict[str, Any],
        investigation: dict[str, Any],
        risk: dict[str, Any],
        response: dict[str, Any],
    ) -> dict[str, Any]:
        """Generate structured explainable incident report without modifying production ML weights."""
        generated_at = datetime.now(timezone.utc).isoformat()
        inv_evidence = investigation.get("evidence") if isinstance(investigation.get("evidence"), dict) else {}
        ids_evidence = (
            risk.get("ids_evidence")
            if isinstance(risk.get("ids_evidence"), dict)
            else inv_evidence.get("ids_rule_evidence")
        )
        label_provenance = (
            (ids_evidence or {}).get("label_provenance")
            or detection.get("label_provenance")
            or event.get("label_provenance")
            or investigation.get("observed_network_evidence", {}).get("label_provenance")
        )
        is_ids_alert = bool(
            (ids_evidence or {}).get("ids_alert_present")
            or str(label_provenance or "").strip().lower() == "ids_alert"
        )
        if not isinstance(ids_evidence, dict):
            ids_evidence = {
                "ids_alert_present": is_ids_alert,
                "source_type": event.get("source_type"),
                "label_provenance": "ids_alert" if is_ids_alert else None,
            }
        coverage_warning = detection.get("feature_coverage_warning") or detection.get("coverage_warning")
        low_feature_coverage = bool(
            detection.get("low_feature_coverage")
            or risk.get("low_feature_coverage", False)
        )
        ml_confidence_reliable = bool(
            risk.get("ml_confidence_reliable")
            if "ml_confidence_reliable" in risk
            else not low_feature_coverage
        )
        ml_ids_conflict = bool(
            risk.get("ml_ids_conflict")
            or (is_ids_alert and not bool(detection.get("is_malicious")))
        )
        human_review_required = bool(
            risk.get("human_review_required")
            or ml_ids_conflict
        )
        report = {
            "incident_uid": incident_uid,
            "generated_at": generated_at,
            "event_context": {
                "source_type": event.get("source_type"),
                "label_provenance": label_provenance,
                "source_ip": event.get("source_ip"),
                "destination_ip": event.get("destination_ip"),
                "source_port": event.get("source_port"),
                "destination_port": event.get("destination_port"),
                "protocol": event.get("protocol"),
            },
            "detection": {
                "model_name": detection.get("model_name"),
                "algorithm": detection.get("algorithm"),
                "predicted_label": detection.get("predicted_label"),
                "attack_category": detection.get("attack_category"),
                "is_malicious": detection.get("is_malicious"),
                "confidence": detection.get("confidence"),
                "ml_confidence_reliable": ml_confidence_reliable,
                "inference_time_ms": detection.get("inference_time_ms"),
                "populated_feature_count": detection.get("populated_feature_count"),
                "total_feature_count": detection.get("total_feature_count"),
                "feature_coverage_percentage": detection.get("feature_coverage_percentage"),
                "low_feature_coverage": low_feature_coverage,
                "feature_coverage_warning": coverage_warning,
                "label_provenance": label_provenance,
                "evidence_separation": (
                    "Upstream IDS alert evidence (label_provenance='ids_alert') reported separately from ML flow classification."
                    if is_ids_alert
                    else "Supervised ML flow classification."
                ),
            },
            "ml_evidence": {
                "predicted_label": detection.get("predicted_label"),
                "attack_category": detection.get("attack_category"),
                "is_malicious": detection.get("is_malicious"),
                "ml_confidence": detection.get("confidence"),
                "ml_confidence_reliable": ml_confidence_reliable,
                "ml_risk_score": risk.get("ml_risk_score", risk.get("risk_score")),
                "ml_risk_level": risk.get("ml_risk_level", risk.get("risk_level")),
                "populated_feature_count": detection.get("populated_feature_count"),
                "total_feature_count": detection.get("total_feature_count"),
                "feature_coverage_percentage": detection.get("feature_coverage_percentage"),
                "low_feature_coverage": low_feature_coverage,
                "feature_coverage_warning": coverage_warning,
            },
            "ids_evidence": ids_evidence,
            "evidence_conflict": {
                "ml_ids_conflict": ml_ids_conflict,
                "human_review_required": human_review_required,
                "reason": (
                    "Trusted IDS alert raised while ML flow classifier predicted BENIGN; "
                    "human review is required and the IDS alert must not be treated as harmless."
                    if ml_ids_conflict
                    else None
                ),
            },
            "investigation": {
                "repeated_pattern_count": investigation.get("repeated_pattern_count"),
                "observed_network_evidence": investigation.get("observed_network_evidence"),
                "historical_event_patterns": investigation.get("historical_event_patterns"),
                "inferred_findings": investigation.get("inferred_findings"),
                "suggested_mitre_mappings": investigation.get("suggested_mitre_mappings"),
                "mitre_tactics": investigation.get("mitre_tactics"),
                "mitre_techniques": investigation.get("mitre_techniques"),
                "unavailable_data": investigation.get("unavailable_data"),
                "summary": investigation.get("summary"),
                "llm_used": investigation.get("llm_used"),
            },
            "risk_assessment": risk,
            "risk_level_rationale": risk.get("explanation"),
            "response": response,
            "containment_status": {
                "is_actual_containment": False,
                "simulation_mode": bool(response.get("simulation_mode", True)),
                "execution_status": response.get("execution_status"),
                "note": (
                    "All response actions operate in simulation mode only; "
                    "no live host firewall rules or network controls were modified."
                ),
            },
        }

        ids_clause = (
            f" Triggered by upstream IDS alert ({event.get('source_type')}, label_provenance='ids_alert'); "
            f"ML flow classifier predicted {detection.get('predicted_label')} "
            f"(confidence_reliable={ml_confidence_reliable})."
            if is_ids_alert
            else ""
        )
        conflict_clause = (
            " Evidence conflict (ml_ids_conflict=True): human review required; IDS alert is not treated as harmless."
            if ml_ids_conflict
            else ""
        )
        narrative = (
            f"Incident {incident_uid}: {detection.get('attack_category')} detected from "
            f"{event.get('source_ip')} -> {event.get('destination_ip')} "
            f"(confidence={float(detection.get('confidence', 0.0)):.2%})."
            f"{ids_clause}{conflict_clause} "
            f"ML Risk scored {risk.get('risk_score')}/100 ({risk.get('risk_level')}). "
            f"Recommended action '{response.get('action_type')}' has approval status "
            f"'{response.get('approval_status')}' and execution status '{response.get('execution_status')}' "
            f"(simulation mode only; no real containment applied)."
        )

        return {
            "report_json": report,
            "summary": narrative,
        }
