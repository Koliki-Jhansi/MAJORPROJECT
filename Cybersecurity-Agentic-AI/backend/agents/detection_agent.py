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
        return {
            **prediction,
            "should_investigate": bool(prediction["is_malicious"]),
        }
