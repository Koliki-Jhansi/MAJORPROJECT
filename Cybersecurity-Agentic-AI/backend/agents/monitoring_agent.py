"""Agent 1: Network Monitoring Agent for ingesting, validating, and normalizing events."""

from datetime import datetime, timezone
import hashlib
import io
import json
import math
from typing import Any

import pandas as pd

from services.event_persistence import (
    compute_canonical_event_uid,
    parse_and_validate_event_timestamp,
    validate_label_metadata,
    validate_optional_identifier,
)
from services.suricata_service import parse_suricata_eve_records
from services.wazuh_service import normalize_wazuh_alerts

REQUIRED_NETWORK_KEYS = ("source_ip", "destination_ip")


def _extract_ip(row: dict[str, Any], candidates: tuple[str, ...], default: str = "Not Available") -> str:
    """Extract a non-placeholder IP value from candidate keys, or return default."""
    normalized_map = {
        str(k).strip().lower().replace("_", " "): v
        for k, v in row.items()
    }
    for name in candidates:
        key_norm = name.strip().lower().replace("_", " ")
        val = normalized_map.get(key_norm)
        if val is None:
            continue
        text = str(val).strip()
        if not text or text.lower() in {"nan", "none", "null", "0.0.0.0", "::"}:
            continue
        return text
    return default


def _pick_first(row: dict[str, Any], candidates: tuple[str, ...], default: Any = None) -> Any:
    """Find first non-empty key from candidate column names (case-insensitive)."""
    lowered_map = {str(k).strip().lower(): v for k, v in row.items()}
    for name in candidates:
        val = lowered_map.get(name.lower())
        if val is not None and str(val).strip() != "" and str(val).strip().lower() != "nan":
            return val
    return default


def _to_int_or_none(val: Any) -> int | None:
    """Safely cast port values to int or None."""
    if val is None or str(val).strip() == "":
        return None
    try:
        num = int(float(val))
        return num if 0 <= num <= 65535 else None
    except (TypeError, ValueError):
        return None


def _parse_timestamp_with_origin(raw_ts: Any) -> tuple[datetime, bool]:
    """Parse incoming timestamp string or default to current UTC time.

    Returns (timestamp, is_explicit) so callers know whether the timestamp came
    from the input payload or was generated at ingestion time.
    """
    if isinstance(raw_ts, datetime):
        return (raw_ts if raw_ts.tzinfo else raw_ts.replace(tzinfo=timezone.utc)), True
    if raw_ts is not None and str(raw_ts).strip() != "":
        try:
            parsed = datetime.fromisoformat(str(raw_ts).strip().replace("Z", "+00:00"))
            return (parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)), True
        except ValueError:
            pass
    return datetime.now(timezone.utc), False


def _parse_timestamp(raw_ts: Any) -> datetime:
    """Parse incoming timestamp string or default to current UTC time."""
    parsed, _ = _parse_timestamp_with_origin(raw_ts)
    return parsed


def _canonicalize_value(value: Any) -> Any:
    """Canonicalize values (converting non-finite floats to None) for deterministic hashing."""
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, dict):
        return {str(k).strip(): _canonicalize_value(v) for k, v in sorted(value.items(), key=lambda kv: str(kv[0]).strip())}
    if isinstance(value, list):
        return [_canonicalize_value(item) for item in value]
    return value


def _compute_event_uid(normalized: dict[str, Any], include_timestamp: bool = True) -> str:
    """Create a deterministic fingerprint for duplicate event detection.

    When include_timestamp is False (e.g., timestamp-less CICIDS2017 CSVs),
    the generated ingestion timestamp is excluded so re-uploads produce the
    same deterministic UID.
    """
    fingerprint_payload: dict[str, Any] = {
        "source_type": normalized["source_type"],
        "source_ip": normalized["source_ip"],
        "destination_ip": normalized["destination_ip"],
        "source_port": normalized["source_port"],
        "destination_port": normalized["destination_port"],
        "protocol": normalized["protocol"],
        "raw_features": _canonicalize_value(normalized["raw_features"]),
    }
    if include_timestamp:
        fingerprint_payload["event_timestamp"] = normalized["event_timestamp"].isoformat()
    encoded = json.dumps(fingerprint_payload, sort_keys=True, default=str).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()[:32]


class NetworkMonitoringAgent:
    """Validates and normalizes telemetry from CSV, Suricata, Wazuh, and direct API calls."""

    name = "MonitoringAgent"

    def validate_and_normalize(
        self,
        raw_event: dict[str, Any],
        source_type: str = "api",
        sensor_id: str | None = None,
        capture_session_id: str | None = None,
    ) -> dict[str, Any]:
        """Validate a single event record and normalize into standard schema."""
        resolved_source_type = str(raw_event.get("source_type") or source_type).strip().lower()
        ip_default = "0.0.0.0" if resolved_source_type == "wazuh" else "Not Available"
        src_ip = _extract_ip(
            raw_event,
            ("source_ip", "Source IP", "Src IP", "srcip", "src", "ip.src", "id.orig_h", "client_ip"),
            default=ip_default,
        )
        dst_ip = _extract_ip(
            raw_event,
            ("destination_ip", "Destination IP", "Dst IP", "dest_ip", "dst_ip", "dstip", "dst", "ip.dst", "id.resp_h", "server_ip"),
            default=ip_default,
        )
        src_port = _to_int_or_none(
            _pick_first(raw_event, ("source_port", "Source Port", "Src Port", "src_port", "sport"))
        )
        dst_port = _to_int_or_none(
            _pick_first(
                raw_event,
                ("destination_port", "Destination Port", "Dst Port", "dest_port", "dport"),
            )
        )
        raw_proto = _pick_first(raw_event, ("protocol", "Protocol", "proto"))
        if raw_proto is not None:
            protocol: str | None = str(raw_proto).strip().upper()
        elif str(raw_event.get("source_type") or source_type) == "wazuh":
            protocol = None
        else:
            protocol = "TCP"
        event_ts, ingested_at, has_explicit_ts = parse_and_validate_event_timestamp(
            _pick_first(raw_event, ("event_timestamp", "Timestamp", "timestamp", "stime"))
        )
        if raw_event.get("timestamp_is_explicit") is False:
            has_explicit_ts = False
        resolved_sensor_id = validate_optional_identifier(
            sensor_id if sensor_id is not None else raw_event.get("sensor_id"),
            "sensor_id",
        )
        resolved_capture_id = validate_optional_identifier(
            capture_session_id if capture_session_id is not None else raw_event.get("capture_session_id"),
            "capture_session_id",
        )
        # External ingestion must never accept caller-asserted ground-truth labels or verified provenance.
        # Only Suricata and Wazuh telemetry may carry ids_alert provenance.
        gt_label, label_prov = validate_label_metadata(
            None,
            raw_event.get("label_provenance"),
            allow_verified=False,
        )
        if label_prov == "ids_alert" and resolved_source_type not in {"suricata", "wazuh"}:
            label_prov = None

        # Preserve explicit raw_features dict if provided; otherwise extract numeric/flow fields.
        if isinstance(raw_event.get("raw_features"), dict):
            features = {str(k).strip(): v for k, v in raw_event["raw_features"].items()}
        else:
            excluded = {
                "source_ip",
                "destination_ip",
                "source_port",
                "destination_port",
                "protocol",
                "event_timestamp",
                "event_uid",
                "source_type",
                "raw_payload",
                "label",
                "sensor_id",
                "capture_session_id",
                "ground_truth_label",
                "label_provenance",
                "Source IP",
                "Destination IP",
                "Timestamp",
                "Label",
                "Flow ID",
            }
            features = {
                str(k).strip(): v
                for k, v in raw_event.items()
                if str(k).strip() not in excluded
            }

        if dst_port is not None and "Destination Port" not in features:
            features["Destination Port"] = dst_port

        normalized = {
            "source_type": str(raw_event.get("source_type") or source_type),
            "source_ip": src_ip,
            "destination_ip": dst_ip,
            "source_port": src_port,
            "destination_port": dst_port,
            "protocol": protocol,
            "event_timestamp": event_ts,
            "ingested_at": ingested_at,
            "timestamp_is_explicit": has_explicit_ts,
            "sensor_id": resolved_sensor_id,
            "capture_session_id": resolved_capture_id,
            "ground_truth_label": gt_label,
            "label_provenance": label_prov,
            "raw_features": features,
            "raw_payload": raw_event.get("raw_payload"),
        }
        # Always compute canonical server-side UID (never trust client-supplied event_uid)
        normalized["event_uid"] = compute_canonical_event_uid(normalized)
        return normalized

    def ingest_csv_bytes(
        self,
        csv_bytes: bytes,
        max_rows: int = 500,
        sensor_id: str | None = None,
        capture_session_id: str | None = None,
    ) -> list[dict[str, Any]]:
        """Parse uploaded CSV network flow bytes into validated normalized events."""
        df = pd.read_csv(io.BytesIO(csv_bytes), nrows=max_rows, low_memory=False)
        df.columns = [str(c).strip() for c in df.columns]
        records = df.to_dict(orient="records")
        return [
            self.validate_and_normalize(
                row,
                source_type="csv",
                sensor_id=sensor_id,
                capture_session_id=capture_session_id,
            )
            for row in records
        ]

    def ingest_suricata(
        self,
        records: list[dict[str, Any]],
        sensor_id: str | None = None,
        capture_session_id: str | None = None,
    ) -> list[dict[str, Any]]:
        """Normalize Suricata EVE JSON records."""
        parsed = parse_suricata_eve_records(records)
        return [
            self.validate_and_normalize(
                rec,
                source_type="suricata",
                sensor_id=sensor_id,
                capture_session_id=capture_session_id,
            )
            for rec in parsed
        ]

    def ingest_wazuh(
        self,
        alerts: list[dict[str, Any]],
        sensor_id: str | None = None,
        capture_session_id: str | None = None,
    ) -> list[dict[str, Any]]:
        """Normalize Wazuh alert records."""
        parsed = normalize_wazuh_alerts(alerts)
        return [
            self.validate_and_normalize(
                rec,
                source_type="wazuh",
                sensor_id=sensor_id,
                capture_session_id=capture_session_id,
            )
            for rec in parsed
        ]
