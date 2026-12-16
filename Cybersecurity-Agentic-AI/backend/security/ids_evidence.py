"""Trusted IDS rule-evidence extraction and ML/IDS conflict helpers."""

from typing import Any

TRUSTED_IDS_SOURCE_TYPES = {"suricata", "wazuh"}
BENIGN_PREDICTION_LABELS = {"benign", "normal", "0"}


def is_ml_benign(detection: dict[str, Any] | None) -> bool:
    """Return True when ML detection indicates a benign/normal classification."""
    if not isinstance(detection, dict):
        return False
    if "is_malicious" in detection and detection.get("is_malicious") is not None:
        return not bool(detection.get("is_malicious"))
    label = str(detection.get("predicted_label") or "").strip().lower()
    if label:
        return label in BENIGN_PREDICTION_LABELS
    return False


def extract_trusted_ids_evidence(event: dict[str, Any] | None) -> dict[str, Any]:
    """Extract raw Suricata/Wazuh rule metadata only for validated IDS alert provenance."""
    if not isinstance(event, dict):
        return {"ids_alert_present": False, "source_type": None, "label_provenance": None}

    src_type = str(event.get("source_type") or "").strip().lower() or None
    prov = str(event.get("label_provenance") or "").strip().lower() or None
    if src_type not in TRUSTED_IDS_SOURCE_TYPES or prov != "ids_alert":
        return {"ids_alert_present": False, "source_type": src_type, "label_provenance": None}

    raw_payload = event.get("raw_payload") if isinstance(event.get("raw_payload"), dict) else {}

    if src_type == "suricata":
        event_type = raw_payload.get("event_type")
        if event_type is not None and str(event_type).strip().lower() != "alert":
            return {"ids_alert_present": False, "source_type": src_type, "label_provenance": None}
        alert_obj = raw_payload.get("alert") if isinstance(raw_payload.get("alert"), dict) else {}
        return {
            "ids_alert_present": True,
            "source_type": "suricata",
            "label_provenance": "ids_alert",
            "alert": {
                "signature_id": alert_obj.get("signature_id"),
                "signature": alert_obj.get("signature"),
                "severity": alert_obj.get("severity"),
                "category": alert_obj.get("category"),
            },
        }

    # Wazuh trusted IDS alert
    rule_obj = raw_payload.get("rule") if isinstance(raw_payload.get("rule"), dict) else {}
    return {
        "ids_alert_present": True,
        "source_type": "wazuh",
        "label_provenance": "ids_alert",
        "rule": {
            "id": rule_obj.get("id"),
            "description": rule_obj.get("description"),
            "level": rule_obj.get("level"),
            "groups": rule_obj.get("groups"),
            "mitre": rule_obj.get("mitre"),
        },
    }
