"""Hardened Suricata EVE JSON/NDJSON parser and validator."""

from __future__ import annotations

import ipaddress
import json
from pathlib import Path
from typing import Any

SUPPORTED_EVE_EVENT_TYPES = frozenset({"alert", "flow"})
MAX_NDJSON_LINE_BYTES = 65_536
MAX_RECORD_ERRORS_REPORTED = 50


def _is_valid_ip(value: Any) -> bool:
    if not isinstance(value, str) or not value.strip():
        return False
    try:
        ipaddress.ip_address(value.strip())
        return True
    except ValueError:
        return False


def _is_valid_port(value: Any) -> bool:
    if value is None:
        return True
    if isinstance(value, bool) or not isinstance(value, int):
        return False
    return 0 <= value <= 65535


def _extract_eve_record(rec: dict[str, Any]) -> tuple[dict[str, Any] | None, str | None]:
    """Validate one parsed Suricata EVE JSON object and convert to MonitoringAgent dict.

    Returns (normalized_input_dict, error_category).
    """
    raw_event_type = rec.get("event_type")
    if raw_event_type is not None:
        if not isinstance(raw_event_type, str) or not raw_event_type.strip():
            return None, "structurally_invalid"
        event_type = raw_event_type.strip().lower()
        if event_type not in SUPPORTED_EVE_EVENT_TYPES:
            return None, "unsupported_event_type"
    else:
        event_type = None

    src_ip = rec.get("src_ip")
    dest_ip = rec.get("dest_ip")
    if not (_is_valid_ip(src_ip) and _is_valid_ip(dest_ip)):
        return None, "structurally_invalid"

    src_port = rec.get("src_port")
    dest_port = rec.get("dest_port")
    if not (_is_valid_port(src_port) and _is_valid_port(dest_port)):
        return None, "structurally_invalid"

    raw_proto = rec.get("proto")
    if raw_proto is not None and (not isinstance(raw_proto, str) or not raw_proto.strip()):
        return None, "structurally_invalid"
    proto = str(raw_proto).strip().upper() if raw_proto else "TCP"

    alert = rec.get("alert")
    if alert is not None and not isinstance(alert, dict):
        return None, "structurally_invalid"
    alert = alert or {}

    flow = rec.get("flow")
    if flow is not None and not isinstance(flow, dict):
        return None, "structurally_invalid"
    flow = flow or {}

    # Preserve relevant flow/alert numeric features without assuming all keys exist
    try:
        features = {
            "Destination Port": int(dest_port) if dest_port is not None else 0,
            "Flow Duration": float(flow.get("age", 0) or 0),
            "Total Fwd Packets": int(flow.get("pkts_toserver", 1) if flow.get("pkts_toserver") is not None else 1),
            "Total Backward Packets": int(flow.get("pkts_toclient", 0) or 0),
            "Total Length of Fwd Packets": int(flow.get("bytes_toserver", 0) or 0),
            "Total Length of Bwd Packets": int(flow.get("bytes_toclient", 0) or 0),
            "Suricata Severity": int(alert.get("severity", 3) if alert.get("severity") is not None else 3),
        }
    except (TypeError, ValueError):
        return None, "structurally_invalid"

    payload_copy = dict(rec)
    if event_type is not None:
        payload_copy["event_type"] = event_type

    return (
        {
            "source_type": "suricata",
            "source_ip": src_ip.strip(),
            "destination_ip": dest_ip.strip(),
            "source_port": src_port,
            "destination_port": dest_port,
            "protocol": proto,
            "event_timestamp": rec.get("timestamp"),
            "label_provenance": "ids_alert" if event_type == "alert" else None,
            "raw_features": features,
            "raw_payload": payload_copy,
        },
        None,
    )


def parse_suricata_eve_records(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Normalize validated Suricata EVE JSON objects (legacy list helper)."""
    normalized: list[dict[str, Any]] = []
    for rec in records:
        if not isinstance(rec, dict):
            continue
        item, err = _extract_eve_record(rec)
        if err is None and item is not None:
            normalized.append(item)
    return normalized


def parse_suricata_upload_text(
    text_content: str,
    max_records: int = 5000,
    max_line_bytes: int = MAX_NDJSON_LINE_BYTES,
) -> dict[str, Any]:
    """Parse Suricata EVE JSON (array/object) or NDJSON line-by-line with malformed-line isolation."""
    events: list[dict[str, Any]] = []
    event_line_numbers: list[int] = []
    errors: list[dict[str, Any]] = []
    counts = {
        "total_lines": 0,
        "empty_lines_skipped": 0,
        "malformed_json_count": 0,
        "structurally_invalid_count": 0,
        "unsupported_event_type_count": 0,
        "line_length_exceeded_count": 0,
    }

    def _record_error(line_no: int, category: str) -> None:
        if len(errors) < MAX_RECORD_ERRORS_REPORTED:
            errors.append({"line_number": line_no, "category": category})

    stripped = text_content.lstrip()
    if stripped.startswith("["):
        parsed_json = json.loads(text_content)
        if not isinstance(parsed_json, list):
            raise ValueError("Expected JSON array.")
        for idx, item in enumerate(parsed_json[:max_records], start=1):
            counts["total_lines"] += 1
            if not isinstance(item, dict):
                counts["structurally_invalid_count"] += 1
                _record_error(idx, "structurally_invalid")
                continue
            item_bytes = len(json.dumps(item, separators=(",", ":")).encode("utf-8"))
            if item_bytes > max_line_bytes:
                counts["line_length_exceeded_count"] += 1
                _record_error(idx, "line_too_long")
                continue
            ev, err = _extract_eve_record(item)
            if err is not None or ev is None:
                counts[f"{err}_count"] += 1
                _record_error(idx, err or "structurally_invalid")
                continue
            events.append(ev)
            event_line_numbers.append(idx)
    else:
        for line_no, raw_line in enumerate(text_content.splitlines(), start=1):
            counts["total_lines"] += 1
            if not raw_line.strip():
                counts["empty_lines_skipped"] += 1
                continue
            if len(raw_line.encode("utf-8")) > max_line_bytes:
                counts["line_length_exceeded_count"] += 1
                _record_error(line_no, "line_too_long")
                continue
            try:
                obj = json.loads(raw_line)
            except json.JSONDecodeError:
                counts["malformed_json_count"] += 1
                _record_error(line_no, "malformed_json")
                continue
            if not isinstance(obj, dict):
                counts["structurally_invalid_count"] += 1
                _record_error(line_no, "structurally_invalid")
                continue
            ev, err = _extract_eve_record(obj)
            if err is not None or ev is None:
                counts[f"{err}_count"] += 1
                _record_error(line_no, err or "structurally_invalid")
                continue
            events.append(ev)
            event_line_numbers.append(line_no)
            if len(events) >= max_records:
                break

    return {
        "events": events,
        "event_line_numbers": event_line_numbers,
        **counts,
        "parsed_valid_count": len(events),
        "errors": errors,
    }


def load_suricata_eve_file(eve_path: str | Path) -> list[dict[str, Any]]:
    """Read newline-delimited Suricata EVE JSON file safely."""
    path = Path(eve_path)
    if not path.is_file():
        raise FileNotFoundError(f"Suricata EVE JSON file not found: {path}")
    return parse_suricata_upload_text(path.read_text(encoding="utf-8"))["events"]
