"""Agent 2: Threat Detection Agent powered by the trained ML intrusion model."""

from pathlib import Path
from typing import Any

from ml.predict import predict_event


class ThreatDetectionAgent:
    """Runs real trained-model inference on normalized network event features."""

    name = "DetectionAgent"

    def run(
        self,
        event: dict[str, Any],
        model_path: str | Path | None = None,
    ) -> dict[str, Any]:
        """Predict whether an event is normal or malicious using the trained ML model."""
        features = dict(event.get("raw_features") or {})
        if event.get("destination_port") is not None and "Destination Port" not in features:
            features["Destination Port"] = event["destination_port"]

        prediction = predict_event(features, model_path=model_path)
        evidence_info = self._assess_evidence(event, prediction)
        return {
            **prediction,
            **evidence_info,
            "should_investigate": bool(
                prediction["is_malicious"]
                or evidence_info["evidence_status"] == "insufficient_or_conflicting"
            ),
        }

    @staticmethod
    def _assess_evidence(event: dict[str, Any], prediction: dict[str, Any]) -> dict[str, Any]:
        """Assess prediction probability margin and corroborating evidence without altering model labels."""
        probs = prediction.get("class_probabilities") or {}
        sorted_probs = sorted((float(v) for v in probs.values()), reverse=True)
        top1 = sorted_probs[0] if sorted_probs else float(prediction.get("confidence", 1.0) or 1.0)
        top2 = sorted_probs[1] if len(sorted_probs) > 1 else 0.0
        top2_margin = round(max(0.0, top1 - top2), 6)

        benign_prob = float(probs.get("BENIGN", top1 if not prediction.get("is_malicious") else 0.0))
        non_benign_prob_mass = round(max(0.0, min(1.0, 1.0 - benign_prob)), 6)

        is_malicious = bool(prediction.get("is_malicious"))
        low_cov = bool(prediction.get("low_feature_coverage"))
        src_type = str(event.get("source_type") or "").strip().lower()
        prov = str(event.get("label_provenance") or "").strip().lower()
        has_trusted_ids = src_type in {"suricata", "wazuh"} and prov == "ids_alert"

        reasons: list[str] = []
        if not is_malicious and has_trusted_ids:
            reasons.append(
                f"ML predicted {prediction.get('predicted_label')} while a trusted {src_type} IDS alert "
                "(label_provenance='ids_alert') was raised."
            )
        if not is_malicious and low_cov and non_benign_prob_mass >= 0.20:
            reasons.append(
                f"Low feature coverage ({prediction.get('populated_feature_count')}/"
                f"{prediction.get('total_feature_count')} features) combined with non-benign probability "
                f"mass ({non_benign_prob_mass:.1%}) leaves traffic classification uncertain."
            )
        if is_malicious and low_cov:
            reasons.append(
                f"Malicious prediction ({prediction.get('predicted_label')}) relies on low feature coverage "
                f"({prediction.get('populated_feature_count')}/{prediction.get('total_feature_count')} features)."
            )
        if is_malicious and top2_margin < 0.15:
            reasons.append(
                f"Close class probability margin ({top2_margin:.3f}) between top candidate classes requires investigation."
            )
        raw_payload = event.get("raw_payload") if isinstance(event.get("raw_payload"), dict) else {}
        if src_type == "chatbot" and raw_payload.get("chatbot_requires_investigation"):
            reasons.append(
                "User-reported cybersecurity incident via multilingual assistant (0/77 network-flow features); "
                "routed through six-agent investigation and risk assessment while preserving flow-model prediction."
            )

        evidence_status = "insufficient_or_conflicting" if reasons else "sufficient"
        return {
            "evidence_status": evidence_status,
            "uncertainty_reason": " ".join(reasons) if reasons else None,
            "top2_margin": top2_margin,
            "non_benign_prob_mass": non_benign_prob_mass,
        }
