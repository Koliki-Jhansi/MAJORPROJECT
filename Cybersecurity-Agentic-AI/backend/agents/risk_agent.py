"""Agent 4: Explainable Risk Assessment Agent with configurable thresholds."""

import math
from typing import Any

from agents.investigation_agent import is_valid_correlation_source_ip
from config import get_settings

CATEGORY_SEVERITY_WEIGHTS: dict[str, float] = {
    "DDoS": 35.0,
    "Exploits": 35.0,
    "Infiltration": 34.0,
    "Botnet": 30.0,
    "Web Attack": 30.0,
    "DoS": 28.0,
    "Brute Force": 25.0,
    "Port Scanning": 18.0,
    "Normal": 0.0,
}


def _safe_confidence(raw_value: Any) -> tuple[float, bool]:
    """Clamp confidence to [0.0, 1.0], returning (value, was_valid)."""
    try:
        val = float(raw_value)
    except (TypeError, ValueError):
        return 0.0, False
    if not math.isfinite(val):
        return 0.0, False
    return max(0.0, min(1.0, val)), True


def _safe_non_negative_int(raw_value: Any, default: int = 0) -> int:
    """Safely parse a non-negative integer."""
    try:
        val = int(raw_value)
    except (TypeError, ValueError):
        return default
    return max(default, val)


class RiskAssessmentAgent:
    """Computes a transparent 0-100 risk score and assigns Low/Medium/High/Critical."""

    name = "RiskAgent"

    def run(
        self,
        detection: dict[str, Any] | None,
        investigation: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Compute explainable risk score from ML confidence, severity, and historical evidence."""
        settings = get_settings()
        det = detection if isinstance(detection, dict) else {}
        inv = investigation if isinstance(investigation, dict) else {}

        is_malicious = bool(det.get("is_malicious"))
        confidence, confidence_valid = _safe_confidence(det.get("confidence", 0.0))
        attack_category = str(det.get("attack_category") or "Suspicious").strip() or "Suspicious"
        inferred_findings = inv.get("inferred_findings") if isinstance(inv.get("inferred_findings"), dict) else {}
        observed_evidence = inv.get("observed_network_evidence") if isinstance(inv.get("observed_network_evidence"), dict) else {}
        inv_evidence = inv.get("evidence") if isinstance(inv.get("evidence"), dict) else {}
        ids_evidence = (
            inv_evidence.get("ids_rule_evidence")
            if isinstance(inv_evidence.get("ids_rule_evidence"), dict)
            else (det.get("ids_evidence") if isinstance(det.get("ids_evidence"), dict) else None)
        )
        low_feature_coverage = bool(
            det.get("low_feature_coverage")
            or inferred_findings.get("low_feature_coverage", False)
        )
        populated_count = det.get("populated_feature_count")
        if populated_count is None:
            populated_count = inferred_findings.get("populated_feature_count")
        total_count = det.get("total_feature_count")
        if total_count is None:
            total_count = inferred_findings.get("total_feature_count")
        coverage_pct = det.get("feature_coverage_percentage")
        if coverage_pct is None:
            coverage_pct = inferred_findings.get("feature_coverage_percentage")
        ml_confidence_reliable = bool(confidence_valid and not low_feature_coverage)

        label_provenance = (
            (ids_evidence or {}).get("label_provenance")
            or det.get("label_provenance")
            or observed_evidence.get("label_provenance")
            or inferred_findings.get("label_provenance")
        )
        is_ids_alert = bool(
            (ids_evidence or {}).get("ids_alert_present")
            or str(label_provenance or "").strip().lower() == "ids_alert"
        )
        if ids_evidence is None:
            ids_evidence = {
                "ids_alert_present": is_ids_alert,
                "source_type": observed_evidence.get("source_type"),
                "label_provenance": "ids_alert" if is_ids_alert else None,
            }

        ml_ids_conflict = bool(is_ids_alert and not is_malicious)
        human_review_required = bool(ml_ids_conflict)

        coverage_note = ""
        if low_feature_coverage:
            cov_detail = (
                f" ({populated_count}/{total_count} features populated)"
                if populated_count is not None and total_count is not None
                else ""
            )
            coverage_note = (
                f" Uncertainty note: ML prediction has low feature coverage{cov_detail} "
                "with missing features median-imputed, so ML confidence is not reliable."
            )
        ids_note = ""
        if is_ids_alert:
            ids_note = (
                " Upstream IDS alert evidence (label_provenance='ids_alert') is present and kept distinct from ML flow classification."
            )
            if ml_ids_conflict:
                ids_note += (
                    " Evidence conflict detected (ml_ids_conflict=True): ML predicted BENIGN while a trusted IDS alert was raised; "
                    "human review is required (do not treat the IDS alert as harmless)."
                )

        dual_track_meta = {
            "ml_risk_score": 0.0,
            "ml_risk_level": "Low",
            "ml_confidence": round(confidence, 6),
            "ml_confidence_reliable": ml_confidence_reliable,
            "populated_feature_count": populated_count,
            "total_feature_count": total_count,
            "feature_coverage_percentage": coverage_pct,
            "low_feature_coverage": low_feature_coverage,
            "ids_evidence": ids_evidence,
            "ids_alert_present": is_ids_alert,
            "ml_ids_conflict": ml_ids_conflict,
            "human_review_required": human_review_required,
        }

        if not is_malicious:
            benign_explanation = (
                "Assigned ML risk 0.0/100 (Low): traffic classified as normal/benign by the ML flow model."
                + ids_note
                + coverage_note
            )
            return {
                "risk_score": 0.0,
                "risk_level": "Low",
                **dual_track_meta,
                "score_breakdown": {
                    "confidence_component": 0.0,
                    "severity_component": 0.0,
                    "frequency_component": 0.0,
                    "mitre_evidence_component": 0.0,
                    "mitre_policy": "Suggested MITRE mappings are informational only and contribute 0.0 risk points.",
                    **dual_track_meta,
                    "formula": "Benign prediction -> 0.0 risk score",
                    "components": [],
                },
                "explanation": benign_explanation,
            }

        historical_patterns = inv.get("historical_event_patterns")
        src_for_corr = (
            observed_evidence.get("source_ip")
            or inv.get("source_ip")
            or (inv_evidence.get("source_ip") if isinstance(inv_evidence, dict) else None)
        )
        if isinstance(historical_patterns, dict):
            correlation_available = bool(historical_patterns.get("correlation_available"))
            if "correlation_available" not in historical_patterns:
                correlation_available = is_valid_correlation_source_ip(src_for_corr)
            correlation_key = historical_patterns.get("correlation_key")
            total_matching_records = _safe_non_negative_int(
                historical_patterns.get("total_matching_records", historical_patterns.get("historical_events_from_source_ip", 0)),
                default=0,
            )
            if "prior_events_excluding_current" in historical_patterns:
                prior_events_excluding_current = _safe_non_negative_int(
                    historical_patterns.get("prior_events_excluding_current"),
                    default=0,
                )
            else:
                prior_events_excluding_current = max(0, total_matching_records - 1) if correlation_available else 0
            prior_malicious_count = _safe_non_negative_int(
                historical_patterns.get(
                    "prior_malicious_records",
                    historical_patterns.get("prior_malicious_detections_for_source_ip", inv.get("prior_malicious_count", 0)),
                ),
                default=0,
            )
        else:
            correlation_available = is_valid_correlation_source_ip(src_for_corr)
            correlation_key = f"source_ip={str(src_for_corr).strip()}" if correlation_available else None
            prior_events_excluding_current = _safe_non_negative_int(inv.get("repeated_pattern_count", 0), default=0) if correlation_available else 0
            total_matching_records = prior_events_excluding_current + 1 if correlation_available else 0
            prior_malicious_count = _safe_non_negative_int(inv.get("prior_malicious_count", 0), default=0) if correlation_available else 0

        confidence_component = round(confidence * 45.0, 2)
        severity_component = float(CATEGORY_SEVERITY_WEIGHTS.get(attack_category, 22.0))
        if correlation_available:
            frequency_component = round(
                min(20.0, prior_events_excluding_current * 4.0 + prior_malicious_count * 2.0),
                2,
            )
        else:
            prior_events_excluding_current = 0
            prior_malicious_count = 0
            frequency_component = 0.0
        # Suggested MITRE mappings are category heuristics, never confirmed evidence; award 0 points.
        mitre_component = 0.0

        total_score = round(
            min(
                100.0,
                confidence_component + severity_component + frequency_component,
            ),
            2,
        )

        if total_score >= settings.risk_threshold_critical:
            risk_level = "Critical"
            threshold_reason = f"score {total_score} >= Critical threshold ({settings.risk_threshold_critical})"
        elif total_score >= settings.risk_threshold_high:
            risk_level = "High"
            threshold_reason = (
                f"score {total_score} >= High threshold ({settings.risk_threshold_high}) "
                f"and < Critical threshold ({settings.risk_threshold_critical})"
            )
        elif total_score >= settings.risk_threshold_medium:
            risk_level = "Medium"
            threshold_reason = (
                f"score {total_score} >= Medium threshold ({settings.risk_threshold_medium}) "
                f"and < High threshold ({settings.risk_threshold_high})"
            )
        else:
            risk_level = "Low"
            threshold_reason = f"score {total_score} < Medium threshold ({settings.risk_threshold_medium})"

        components = [
            {
                "name": "ml_confidence",
                "points": confidence_component,
                "max_points": 45.0,
                "basis": (
                    f"ML confidence {confidence:.2%} * 45"
                    if confidence_valid
                    else "Invalid or missing ML confidence defaulted to 0.0"
                ),
            },
            {
                "name": "attack_category_severity",
                "points": severity_component,
                "max_points": 35.0,
                "basis": f"Category weight for '{attack_category}'",
            },
            {
                "name": "historical_evidence",
                "points": frequency_component,
                "max_points": 20.0,
                "basis": (
                    f"{prior_events_excluding_current} prior event(s) (excluding current) and "
                    f"{prior_malicious_count} prior malicious record(s) for {correlation_key}"
                    if correlation_available
                    else "Source-based historical correlation unavailable (missing or placeholder source IP); 0.0 points awarded"
                ),
            },
            {
                "name": "suggested_mitre_mappings",
                "points": 0.0,
                "max_points": 0.0,
                "basis": "Suggested category-based MITRE mappings are informational only and do not add risk points.",
            },
        ]

        dual_track_meta["ml_risk_score"] = total_score
        dual_track_meta["ml_risk_level"] = risk_level

        breakdown = {
            "confidence_component": confidence_component,
            "severity_component": severity_component,
            "frequency_component": frequency_component,
            "mitre_evidence_component": mitre_component,
            "mitre_policy": "Suggested MITRE mappings are informational only and contribute 0.0 risk points.",
            "thresholds": {
                "medium": settings.risk_threshold_medium,
                "high": settings.risk_threshold_high,
                "critical": settings.risk_threshold_critical,
            },
            "threshold_evaluation": threshold_reason,
            **dual_track_meta,
            "components": components,
            "formula": "min(100, confidence*45 + category_severity + min(20, max(0, total_src_events-1)*4 + prior_malicious*2))",
        }

        hist_explanation = (
            f"historical evidence ({total_matching_records} total matching record(s), "
            f"{prior_events_excluding_current} prior record(s) excluding current, "
            f"{prior_malicious_count} prior malicious record(s)) contributed {frequency_component}/20"
            if correlation_available
            else "historical evidence was unavailable (missing or placeholder source IP) and contributed 0.0/20"
        )
        explanation = (
            f"Assigned {risk_level} risk (score {total_score}/100; {threshold_reason}) for {attack_category}: "
            f"ML confidence contributed {confidence_component}/45"
            f"{' (missing/invalid confidence defaulted to 0)' if not confidence_valid else ''}, "
            f"attack severity contributed {severity_component}/35, and "
            f"{hist_explanation}. Suggested MITRE ATT&CK mappings contributed 0/0 points."
            + ids_note
            + coverage_note
        )

        return {
            "risk_score": total_score,
            "risk_level": risk_level,
            **dual_track_meta,
            "score_breakdown": breakdown,
            "explanation": explanation,
        }
