"""Agent 3: Autonomous Threat Investigation Agent with separated evidence & suggested MITRE mapping."""

from typing import Any

from sqlalchemy.orm import Session

from database.models import DetectionResult, NetworkEvent
from security.ids_evidence import extract_trusted_ids_evidence, is_ml_benign
from security.mitre_mapping import map_attack_to_mitre
from services.llm_service import generate_investigation_narrative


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
        source_ip = str(event.get("source_ip") or "0.0.0.0")
        destination_ip = str(event.get("destination_ip") or "0.0.0.0")
        attack_category = str(detection.get("attack_category") or "Suspicious")
        try:
            confidence = float(detection.get("confidence", 0.0) or 0.0)
        except (TypeError, ValueError):
            confidence = 0.0

        historical_count = 1
        prior_malicious_count = 0
        db_queried = False
        if db is not None:
            db_queried = True
            historical_count = (
                db.query(NetworkEvent)
                .filter(NetworkEvent.source_ip == source_ip)
                .count()
            )
            historical_count = max(1, historical_count)
            prior_malicious_count = (
                db.query(DetectionResult)
                .join(NetworkEvent, DetectionResult.event_id == NetworkEvent.id)
                .filter(
                    NetworkEvent.source_ip == source_ip,
                    DetectionResult.is_malicious.is_(True),
                )
                .count()
            )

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

        historical_event_patterns = {
            "db_queried": db_queried,
            "historical_events_from_source_ip": historical_count,
            "prior_malicious_detections_for_source_ip": prior_malicious_count,
            "repeat_pattern_observed": historical_count > 1,
        }

        coverage_warning = detection.get("feature_coverage_warning") or detection.get("coverage_warning")
        low_feature_coverage = bool(detection.get("low_feature_coverage", False))
        ml_confidence_reliable = not low_feature_coverage
        ids_evidence = extract_trusted_ids_evidence(event)
        ml_ids_conflict = bool(ids_evidence.get("ids_alert_present") and is_ml_benign(detection))
        human_review_required = bool(ml_ids_conflict or low_feature_coverage)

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
            "inference_basis": "Supervised ML flow classification (not packet payload inspection).",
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
        deterministic_summary = (
            f"Observed {event.get('protocol', 'UNKNOWN')} traffic from {source_ip} to "
            f"{destination_ip}:{event.get('destination_port')}. "
            f"Inferred {attack_category} ({detection.get('predicted_label')}) via ML with {confidence:.2%} confidence. "
            f"Historical DB query found {historical_count} event(s) and {prior_malicious_count} prior malicious "
            f"detection(s) for {source_ip}. "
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
            "repeated_pattern_count": historical_count,
            "prior_malicious_count": prior_malicious_count,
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
