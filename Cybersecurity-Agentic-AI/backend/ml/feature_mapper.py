"""CICIDS2017 feature alias normalization, safe feature derivation, and eligibility checks."""

import math
from typing import Any

MIN_EVALUATION_COVERAGE_PCT = 50.0

# Verified CICFlowMeter / CICIDS2018-style column aliases mapped onto CICIDS2017 77-feature names.
FEATURE_ALIASES: dict[str, str] = {
    "dst port": "Destination Port",
    "dest port": "Destination Port",
    "dport": "Destination Port",
    "flow duration": "Flow Duration",
    "tot fwd pkts": "Total Fwd Packets",
    "tot bwd pkts": "Total Backward Packets",
    "totlen fwd pkts": "Total Length of Fwd Packets",
    "totlen bwd pkts": "Total Length of Bwd Packets",
    "fwd pkt len max": "Fwd Packet Length Max",
    "fwd pkt len min": "Fwd Packet Length Min",
    "fwd pkt len mean": "Fwd Packet Length Mean",
    "fwd pkt len std": "Fwd Packet Length Std",
    "bwd pkt len max": "Bwd Packet Length Max",
    "bwd pkt len min": "Bwd Packet Length Min",
    "bwd pkt len mean": "Bwd Packet Length Mean",
    "bwd pkt len std": "Bwd Packet Length Std",
    "flow byts/s": "Flow Bytes/s",
    "flow pkts/s": "Flow Packets/s",
    "fwd pkts/s": "Fwd Packets/s",
    "bwd pkts/s": "Bwd Packets/s",
    "pkt len min": "Min Packet Length",
    "pkt len max": "Max Packet Length",
    "pkt len mean": "Packet Length Mean",
    "pkt len std": "Packet Length Std",
    "pkt len var": "Packet Length Variance",
    "fin flag cnt": "FIN Flag Count",
    "syn flag cnt": "SYN Flag Count",
    "rst flag cnt": "RST Flag Count",
    "psh flag cnt": "PSH Flag Count",
    "ack flag cnt": "ACK Flag Count",
    "urg flag cnt": "URG Flag Count",
    "cwe flag count": "CWE Flag Count",
    "ece flag cnt": "ECE Flag Count",
    "pkt size avg": "Average Packet Size",
    "fwd seg size avg": "Avg Fwd Segment Size",
    "bwd seg size avg": "Avg Bwd Segment Size",
    "fwd header len": "Fwd Header Length",
    "bwd header len": "Bwd Header Length",
    "init fwd win byts": "Init_Win_bytes_forward",
    "init bwd win byts": "Init_Win_bytes_backward",
    "fwd act data pkts": "act_data_pkt_fwd",
    "fwd seg size min": "min_seg_size_forward",
}


def _to_finite_float(val: Any) -> float | None:
    if val is None or val == "":
        return None
    try:
        num = float(val)
    except (TypeError, ValueError):
        return None
    return num if math.isfinite(num) else None


def normalize_and_derive_features(
    raw_features: dict[str, Any] | None,
    expected_features: list[str],
    destination_port: int | None = None,
) -> dict[str, Any]:
    """Normalize CSV/event feature keys, derive reliably calculable fields, and check eligibility."""
    canonical_lookup = {col.strip().lower(): col for col in expected_features}
    mapped: dict[str, float] = {}

    if isinstance(raw_features, dict):
        for raw_key, raw_val in raw_features.items():
            key_lower = str(raw_key).strip().lower()
            target_col = canonical_lookup.get(key_lower) or FEATURE_ALIASES.get(key_lower)
            if not target_col or target_col not in canonical_lookup.values():
                continue
            num = _to_finite_float(raw_val)
            if num is not None and target_col not in mapped:
                mapped[target_col] = num

    if "Destination Port" not in mapped and destination_port is not None:
        port_num = _to_finite_float(destination_port)
        if port_num is not None and 0 <= port_num <= 65535:
            mapped["Destination Port"] = port_num

    # Derive missing rate/ratio features ONLY when all source operands exist and denominators > 0.
    derived_features: list[str] = []
    dur_us = mapped.get("Flow Duration")
    fwd_pkts = mapped.get("Total Fwd Packets")
    bwd_pkts = mapped.get("Total Backward Packets")
    fwd_bytes = mapped.get("Total Length of Fwd Packets")
    bwd_bytes = mapped.get("Total Length of Bwd Packets")

    if dur_us is not None and dur_us > 0:
        dur_sec = dur_us / 1_000_000.0
        if "Flow Bytes/s" not in mapped and fwd_bytes is not None and bwd_bytes is not None:
            mapped["Flow Bytes/s"] = (fwd_bytes + bwd_bytes) / dur_sec
            derived_features.append("Flow Bytes/s")
        if "Flow Packets/s" not in mapped and fwd_pkts is not None and bwd_pkts is not None:
            mapped["Flow Packets/s"] = (fwd_pkts + bwd_pkts) / dur_sec
            derived_features.append("Flow Packets/s")
        if "Fwd Packets/s" not in mapped and fwd_pkts is not None:
            mapped["Fwd Packets/s"] = fwd_pkts / dur_sec
            derived_features.append("Fwd Packets/s")
        if "Bwd Packets/s" not in mapped and bwd_pkts is not None:
            mapped["Bwd Packets/s"] = bwd_pkts / dur_sec
            derived_features.append("Bwd Packets/s")

    if "Down/Up Ratio" not in mapped and fwd_pkts is not None and fwd_pkts > 0 and bwd_pkts is not None:
        mapped["Down/Up Ratio"] = bwd_pkts / fwd_pkts
        derived_features.append("Down/Up Ratio")

    if "Avg Fwd Segment Size" not in mapped and fwd_pkts is not None and fwd_pkts > 0 and fwd_bytes is not None:
        mapped["Avg Fwd Segment Size"] = fwd_bytes / fwd_pkts
        derived_features.append("Avg Fwd Segment Size")

    if "Avg Bwd Segment Size" not in mapped and bwd_pkts is not None and bwd_pkts > 0 and bwd_bytes is not None:
        mapped["Avg Bwd Segment Size"] = bwd_bytes / bwd_pkts
        derived_features.append("Avg Bwd Segment Size")

    if (
        "Average Packet Size" not in mapped
        and fwd_pkts is not None
        and bwd_pkts is not None
        and (fwd_pkts + bwd_pkts) > 0
        and fwd_bytes is not None
        and bwd_bytes is not None
    ):
        mapped["Average Packet Size"] = (fwd_bytes + bwd_bytes) / (fwd_pkts + bwd_pkts)
        derived_features.append("Average Packet Size")

    missing_features = [col for col in expected_features if col not in mapped]
    populated = len(expected_features) - len(missing_features)
    total = len(expected_features)
    coverage_pct = round((populated / total) * 100.0, 2) if total > 0 else 0.0
    is_eligible = total > 0 and coverage_pct >= MIN_EVALUATION_COVERAGE_PCT

    if is_eligible:
        explanation = f"Eligible for ML evaluation ({populated}/{total} features populated, {coverage_pct}% coverage)."
    else:
        preview = ", ".join(missing_features[:8])
        more = f" (+{len(missing_features) - 8} more)" if len(missing_features) > 8 else ""
        explanation = (
            f"Insufficient network information for reliable ML evaluation ({populated}/{total} features populated, "
            f"{coverage_pct}% coverage; minimum {MIN_EVALUATION_COVERAGE_PCT}% required). "
            f"Missing features include: {preview}{more}."
        )

    return {
        "features": mapped,
        "populated_feature_count": populated,
        "total_feature_count": total,
        "feature_coverage_percentage": coverage_pct,
        "missing_features": missing_features,
        "derived_features": derived_features,
        "is_eligible": is_eligible,
        "explanation": explanation,
    }
