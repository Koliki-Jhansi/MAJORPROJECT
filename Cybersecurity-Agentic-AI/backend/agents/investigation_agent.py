"""Agent 3: Autonomous Threat Investigation Agent with separated evidence & suggested MITRE mapping."""

from typing import Any

from sqlalchemy.orm import Session

from database.models import DetectionResult, NetworkEvent
from security.ids_evidence import extract_trusted_ids_evidence, is_ml_benign
from security.mitre_mapping import map_attack_to_mitre
from services.llm_service import generate_investigation_narrative


_PLACEHOLDER_IPS = {
    "",
    "0.0.0.0",
    "::",
    "nan",
    "none",
    "null",
    "not available",
    "not available in uploaded data",
    "unavailable",
}


def is_valid_correlation_source_ip(source_ip: Any) -> bool:
    """Return True only when source_ip represents an actual, non-placeholder address."""
    if source_ip is None:
        return False
    text = str(source_ip).strip()
    return bool(text) and text.lower() not in _PLACEHOLDER_IPS


def compute_source_ip_history(
    db: Session | None,
    source_ip: Any,
    current_event_id: int | None = None,
) -> dict[str, Any]:
    """Run one shared historical correlation query; never group by missing/placeholder IPs."""
    if not is_valid_correlation_source_ip(source_ip):
        return {
            "db_queried": db is not None,
            "correlation_available": False,
            "correlation_key": None,
            "total_matching_records": 0,
            "prior_events_excluding_current": 0,
            "prior_malicious_records": 0,
            "historical_events_from_source_ip": 0,
            "prior_malicious_detections_for_source_ip": 0,
            "repeat_pattern_observed": False,
        }

    clean_ip = str(source_ip).strip()
    correlation_key = f"source_ip={clean_ip}"
    if db is None:
        return {
            "db_queried": False,
            "correlation_available": False,
            "correlation_key": correlation_key,
            "total_matching_records": 0,
            "prior_events_excluding_current": 0,
            "prior_malicious_records": 0,
            "historical_events_from_source_ip": 0,
            "prior_malicious_detections_for_source_ip": 0,
            "repeat_pattern_observed": False,
        }

    total_matching = (
        db.query(NetworkEvent)
        .filter(NetworkEvent.source_ip == clean_ip)
        .count()
    )
    prior_events_query = db.query(NetworkEvent).filter(NetworkEvent.source_ip == clean_ip)
    prior_mal_query = (
        db.query(DetectionResult)
        .join(NetworkEvent, DetectionResult.event_id == NetworkEvent.id)
        .filter(
            NetworkEvent.source_ip == clean_ip,
            DetectionResult.is_malicious.is_(True),
        )
    )
    if current_event_id is not None:
        prior_events_query = prior_events_query.filter(NetworkEvent.id != current_event_id)
        prior_mal_query = prior_mal_query.filter(NetworkEvent.id != current_event_id)
        prior_events_excluding_current = prior_events_query.count()
    else:
        prior_events_excluding_current = max(0, total_matching - 1)

    prior_malicious_records = prior_mal_query.count()

    return {
        "db_queried": True,
        "correlation_available": True,
        "correlation_key": correlation_key,
        "total_matching_records": total_matching,
        "prior_events_excluding_current": prior_events_excluding_current,
        "prior_malicious_records": prior_malicious_records,
        "historical_events_from_source_ip": total_matching,
        "prior_malicious_detections_for_source_ip": prior_malicious_records,
        "repeat_pattern_observed": prior_events_excluding_current > 0,
    }


class ThreatInvestigationAgent:
    """Investigates suspicious events by separating observed, historical, inferred, and unavailable evidence."""

    name = "InvestigationAgent"

    def run(
        self,
        event: dict[str, Any],
        detection: dict[str, Any],
        db: Session | None = None,
    ) -> dict[str, Any]:
        """Collect separated supporting evidence, suggested MITRE ATT&CK mappings, and summarize findings."""
        raw_src = event.get("source_ip")
        source_ip = str(raw_src).strip() if is_valid_correlation_source_ip(raw_src) else "Not Available"
        raw_dst = event.get("destination_ip")
        destination_ip = str(raw_dst).strip() if is_valid_correlation_source_ip(raw_dst) else "Not Available"
        current_event_id = event.get("id") or event.get("event_id")
        attack_category = str(detection.get("attack_category") or "Suspicious")
        try:
            confidence = float(detection.get("confidence", 0.0) or 0.0)
        except (TypeError, ValueError):
            confidence = 0.0

        historical_event_patterns = compute_source_ip_history(
            db=db,
            source_ip=raw_src,
            current_event_id=current_event_id,
        )
        db_queried = historical_event_patterns["db_queried"]
        correlation_available = historical_event_patterns["correlation_available"]
        historical_count = historical_event_patterns["total_matching_records"]
        prior_events_excluding_current = historical_event_patterns["prior_events_excluding_current"]
        prior_malicious_count = historical_event_patterns["prior_malicious_records"]

        mitre = map_attack_to_mitre(attack_category)
        raw_features = event.get("raw_features") or {}
        top_telemetry = {
            k: raw_features[k]
            for k in list(raw_features.keys())[:10]
            if raw_features[k] is not None
        }

        event_ts = event.get("event_timestamp")
        event_ts_str = event_ts.isoformat() if hasattr(event_ts, "isoformat") else (str(event_ts) if event_ts else None)

        observed_network_evidence = {
            "source_type": event.get("source_type"),
            "label_provenance": event.get("label_provenance"),
            "event_timestamp": event_ts_str,
            "source_ip": source_ip,
            "destination_ip": destination_ip,
            "source_port": event.get("source_port"),
            "destination_port": event.get("destination_port"),
            "protocol": event.get("protocol"),
            "observed_flow_features": top_telemetry,
            "feature_coverage": detection.get("feature_coverage"),
        }

        coverage_warning = detection.get("feature_coverage_warning") or detection.get("coverage_warning")
        low_feature_coverage = bool(detection.get("low_feature_coverage", False))
        ml_confidence_reliable = not low_feature_coverage
        ids_evidence = extract_trusted_ids_evidence(event)
        ml_ids_conflict = bool(ids_evidence.get("ids_alert_present") and is_ml_benign(detection))
        human_review_required = bool(ml_ids_conflict or low_feature_coverage)

        is_portscan_pred = "port" in attack_category.lower() or "portscan" in str(detection.get("predicted_label") or "").lower()
        portscan_flow_evidence = None
        if is_portscan_pred:
            flow_keys = [
                "Flow Duration",
                "Total Fwd Packets",
                "SYN Flag Count",
                "RST Flag Count",
                "ACK Flag Count",
                "Destination Port",
            ]
            portscan_flow_evidence = {k: raw_features.get(k) for k in flow_keys if k in raw_features}

        inferred_findings = {
            "model_name": detection.get("model_name"),
            "predicted_label": detection.get("predicted_label"),
            "attack_category": attack_category,
            "ml_confidence": confidence,
            "ml_confidence_reliable": ml_confidence_reliable,
            "low_feature_coverage": low_feature_coverage,
            "feature_coverage_warning": coverage_warning,
            "coverage_warning": coverage_warning,
            "populated_feature_count": detection.get("populated_feature_count"),
            "total_feature_count": detection.get("total_feature_count"),
            "feature_coverage_percentage": detection.get("feature_coverage_percentage"),
            "label_provenance": ids_evidence.get("label_provenance"),
            "ml_ids_conflict": ml_ids_conflict,
            "human_review_required": human_review_required,
            "inference_basis": (
                "Supervised ML multi-feature flow classification (PortScan is not inferred solely from destination port; requires independent multi-port log verification)."
                if is_portscan_pred
                else "Supervised ML flow classification (not packet payload inspection)."
            ),
            "portscan_flow_evidence": portscan_flow_evidence,
        }

        suggested_mitre_mappings = {
            "mapping_type": mitre.get("mapping_type", "suggested_category_mapping"),
            "is_confirmed_behavior": False,
            "tactics": mitre["tactics"],
            "techniques": mitre["techniques"],
            "mapping_basis": mitre.get("mapping_basis"),
            "disclaimer": mitre.get("disclaimer"),
        }

        unavailable_data = [
            "external_ip_reputation_feed (not configured; no external lookups fabricated)",
            "full_packet_payload_pcap (flow-level metadata only)",
            "host_process_and_edr_telemetry (not available in network flow event)",
        ]
        if not db_queried:
            unavailable_data.append("historical_database_correlation (no database session provided)")
        elif not correlation_available:
            unavailable_data.append("source_based_historical_correlation (valid source IP unavailable)")
        if detection.get("low_feature_coverage"):
            unavailable_data.append(
                f"complete_ml_feature_vector ({coverage_warning or 'low feature coverage'})"
            )

        evidence = {
            "observed_network_evidence": observed_network_evidence,
            "ids_rule_evidence": ids_evidence,
            "historical_event_patterns": historical_event_patterns,
            "inferred_findings": inferred_findings,
            "suggested_mitre_mappings": suggested_mitre_mappings,
            "unavailable_evidence": unavailable_data,
            "ml_ids_conflict": ml_ids_conflict,
            "human_review_required": human_review_required,
            # Flat compatibility keys preserved for existing downstream consumers
            "source_ip": source_ip,
            "destination_ip": destination_ip,
            "source_port": event.get("source_port"),
            "destination_port": event.get("destination_port"),
            "protocol": event.get("protocol"),
            "predicted_label": detection.get("predicted_label"),
            "attack_category": attack_category,
            "ml_confidence": confidence,
            "historical_events_from_source_ip": historical_count,
            "prior_malicious_detections_for_source_ip": prior_malicious_count,
            "observed_flow_features": top_telemetry,
        }

        technique_ids = [t["id"] for t in mitre["techniques"]]
        if correlation_available:
            hist_phrase = (
                f"Historical DB query ({historical_event_patterns['correlation_key']}) found "
                f"{historical_count} total matching record(s), {prior_events_excluding_current} prior record(s) "
                f"excluding current event, and {prior_malicious_count} prior malicious record(s) "
                "(correlation only, not proof of common attacker identity)."
            )
        else:
            hist_phrase = "Source-based historical correlation is unavailable because source IP is missing or placeholder."
        deterministic_summary = (
            f"Observed {event.get('protocol', 'UNKNOWN')} traffic from {source_ip} to "
            f"{destination_ip}:{event.get('destination_port')}. "
            f"Inferred {attack_category} ({detection.get('predicted_label')}) via ML with {confidence:.2%} confidence. "
            f"{hist_phrase} "
            f"Suggested (unconfirmed) MITRE ATT&CK category mapping: tactics={', '.join(mitre['tactics'])}; "
            f"techniques={', '.join(technique_ids) if technique_ids else 'None'}. "
            "External IP reputation, host EDR telemetry, and raw packet payloads were unavailable."
        )

        summary, llm_used, llm_provider = generate_investigation_narrative(
            evidence_payload={
                "observed_network_evidence": observed_network_evidence,
                "historical_event_patterns": historical_event_patterns,
                "inferred_findings": inferred_findings,
                "suggested_mitre_mappings": suggested_mitre_mappings,
                "unavailable_evidence": unavailable_data,
            },
            deterministic_summary=deterministic_summary,
        )

        return {
            "source_ip": source_ip,
            "destination_ip": destination_ip,
            "repeated_pattern_count": prior_events_excluding_current if correlation_available else 0,
            "prior_malicious_count": prior_malicious_count if correlation_available else 0,
            "observed_network_evidence": observed_network_evidence,
            "historical_event_patterns": historical_event_patterns,
            "inferred_findings": inferred_findings,
            "suggested_mitre_mappings": suggested_mitre_mappings,
            "evidence": evidence,
            "mitre_tactics": mitre["tactics"],
            "mitre_techniques": mitre["techniques"],
            "unavailable_data": unavailable_data,
            "summary": summary,
            "llm_used": llm_used,
            "llm_provider": llm_provider,
        }
