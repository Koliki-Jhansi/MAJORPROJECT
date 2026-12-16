"""Shared NetworkEvent validation, canonical UID generation, and persistence helpers."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import json
import math
import re
from typing import Any

from fastapi import Depends, HTTPException, status
from sqlalchemy.orm import Session

from database.models import NetworkEvent, User
from services.auth_service import get_current_user

_SAFE_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
MAX_FUTURE_TIMESTAMP_SKEW_SECONDS = 300
ALLOWED_LABEL_PROVENANCES = frozenset(
    {"ground_truth", "analyst_verified", "ids_alert", "ml_prediction"}
)
VERIFIED_LABEL_PROVENANCES = frozenset({"ground_truth", "analyst_verified"})
INGESTION_ALLOWED_ROLES = frozenset({"admin", "analyst", "sensor"})


def require_ingestion_role(current_user: User = Depends(get_current_user)) -> User:
    """Require an authenticated admin, analyst, or sensor role for telemetry ingestion."""
    role = (current_user.role or "").strip().lower()
    if role not in INGESTION_ALLOWED_ROLES:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Insufficient permissions for network event ingestion.",
        )
    return current_user


def sanitize_json_value(value: Any) -> Any:
    """Replace non-finite floats (NaN/Inf) with None so PostgreSQL JSON accepts the payload."""
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, dict):
        return {k: sanitize_json_value(v) for k, v in value.items()}
    if isinstance(value, list):
        return [sanitize_json_value(item) for item in value]
    return value


def canonicalize_value(value: Any) -> Any:
    """Canonicalize values (converting non-finite floats to None) for deterministic hashing."""
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, dict):
        return {
            str(k).strip(): canonicalize_value(v)
            for k, v in sorted(value.items(), key=lambda kv: str(kv[0]).strip())
        }
    if isinstance(value, list):
        return [canonicalize_value(item) for item in value]
    return value


def validate_optional_identifier(value: Any, field_name: str) -> str | None:
    """Validate optional sensor_id or capture_session_id format."""
    if value is None:
        return None
    text = str(value).strip()
    if not text or text.lower() in {"none", "null", "nan"}:
        return None
    if not _SAFE_IDENTIFIER_RE.match(text):
        raise ValueError(
            f"Invalid {field_name}: must be 1-64 chars matching [A-Za-z0-9._:-]."
        )
    return text


def parse_and_validate_event_timestamp(
    raw_ts: Any,
    max_future_skew_seconds: int = MAX_FUTURE_TIMESTAMP_SKEW_SECONDS,
) -> tuple[datetime, datetime, bool]:
    """Parse and validate source event_timestamp against server UTC ingested_at.

    Only timezone-aware timestamps are treated as explicit (timestamp_is_explicit=True)
    and normalized to UTC. Timezone-naive timestamps are treated as untrusted/non-explicit
    (timestamp_is_explicit=False, event_timestamp=ingested_at) rather than assuming UTC.
    Raises ValueError on malformed or excessively future-dated timestamps.
    """
    ingested_at = datetime.now(timezone.utc)

    if raw_ts is None or (isinstance(raw_ts, str) and raw_ts.strip() == ""):
        return ingested_at, ingested_at, False

    if isinstance(raw_ts, datetime):
        if raw_ts.tzinfo is None or raw_ts.utcoffset() is None:
            return ingested_at, ingested_at, False
        parsed = raw_ts.astimezone(timezone.utc)
    elif isinstance(raw_ts, str):
        ts_str = raw_ts.strip()
        if ts_str.lower() in {"none", "null", "nan"}:
            return ingested_at, ingested_at, False
        normalized_ts = ts_str[:-1] + "+00:00" if ts_str.endswith("Z") else ts_str
        # Support compact UTC offset like +0000 / -0500
        if len(normalized_ts) >= 5 and normalized_ts[-5] in {"+", "-"} and normalized_ts[-4:].isdigit():
            normalized_ts = normalized_ts[:-2] + ":" + normalized_ts[-2:]
        try:
            parsed = datetime.fromisoformat(normalized_ts)
        except ValueError as exc:
            raise ValueError(f"Malformed event_timestamp: {ts_str!r}") from exc
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            return ingested_at, ingested_at, False
        parsed = parsed.astimezone(timezone.utc)
    else:
        raise ValueError(f"Unsupported event_timestamp type: {type(raw_ts).__name__}")

    if parsed > ingested_at + timedelta(seconds=max_future_skew_seconds):
        raise ValueError(
            f"event_timestamp exceeds allowed future skew of {max_future_skew_seconds}s."
        )

    return parsed, ingested_at, True


def validate_label_metadata(
    ground_truth_label: Any = None,
    label_provenance: Any = None,
    allow_verified: bool = False,
) -> tuple[str | None, str | None]:
    """Enforce that external ingestion never assigns verified ground-truth labels."""
    prov: str | None = None
    if label_provenance is not None and str(label_provenance).strip() != "":
        candidate_prov = str(label_provenance).strip().lower()
        if candidate_prov not in ALLOWED_LABEL_PROVENANCES:
            raise ValueError(f"Unsupported label_provenance: {candidate_prov!r}")
        if candidate_prov in VERIFIED_LABEL_PROVENANCES and not allow_verified:
            prov = None
        else:
            prov = candidate_prov

    gt: str | None = None
    if allow_verified and ground_truth_label is not None and str(ground_truth_label).strip() != "":
        candidate = str(ground_truth_label).strip()[:64]
        if prov in VERIFIED_LABEL_PROVENANCES:
            gt = candidate

    return gt, prov


def compute_canonical_event_uid(normalized: dict[str, Any]) -> str:
    """Compute deterministic server-side SHA-256 UID (ignoring client-supplied event_uid)."""
    raw_payload = normalized.get("raw_payload")
    event_type = None
    flow_id = None
    signature_id = None
    wazuh_alert_id = None
    wazuh_rule_id = None
    wazuh_agent_id = None
    if isinstance(raw_payload, dict):
        event_type = raw_payload.get("event_type")
        flow_id = raw_payload.get("flow_id")
        alert = raw_payload.get("alert")
        if isinstance(alert, dict):
            signature_id = alert.get("signature_id")
        if normalized.get("source_type") == "wazuh":
            wazuh_alert_id = raw_payload.get("id") or raw_payload.get("_id")
            rule = raw_payload.get("rule")
            if isinstance(rule, dict):
                wazuh_rule_id = rule.get("id")
            agent = raw_payload.get("agent")
            if isinstance(agent, dict):
                wazuh_agent_id = agent.get("id")

    payload: dict[str, Any] = {
        "source_type": normalized["source_type"],
        "sensor_id": normalized.get("sensor_id"),
        "capture_session_id": normalized.get("capture_session_id"),
        "event_type": event_type,
        "flow_id": flow_id,
        "signature_id": signature_id,
        "source_ip": normalized["source_ip"],
        "destination_ip": normalized["destination_ip"],
        "source_port": normalized["source_port"],
        "destination_port": normalized["destination_port"],
        "protocol": normalized["protocol"],
        "raw_features": canonicalize_value(normalized["raw_features"]),
    }
    if normalized.get("source_type") == "wazuh":
        payload["wazuh_alert_id"] = wazuh_alert_id
        payload["wazuh_rule_id"] = wazuh_rule_id
        payload["wazuh_agent_id"] = wazuh_agent_id
    if normalized.get("timestamp_is_explicit"):
        payload["event_timestamp"] = normalized["event_timestamp"].astimezone(timezone.utc).isoformat()

    encoded = json.dumps(payload, sort_keys=True, default=str).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()[:32]


def persist_network_event(
    db: Session,
    normalized: dict[str, Any],
    status_value: str = "ingested",
    flush: bool = False,
) -> tuple[NetworkEvent, bool]:
    """Persist a normalized NetworkEvent idempotently via canonical event_uid.

    Returns (NetworkEvent_row, is_duplicate).
    """
    uid = compute_canonical_event_uid(normalized)
    existing = db.query(NetworkEvent).filter(NetworkEvent.event_uid == uid).first()
    if existing is not None:
        return existing, True

    gt_label, provenance = validate_label_metadata(
        normalized.get("ground_truth_label"),
        normalized.get("label_provenance"),
    )
    ingested_at = normalized.get("ingested_at") or datetime.now(timezone.utc)

    row = NetworkEvent(
        event_uid=uid,
        source_type=normalized["source_type"],
        source_ip=normalized["source_ip"],
        destination_ip=normalized["destination_ip"],
        source_port=normalized.get("source_port"),
        destination_port=normalized.get("destination_port"),
        protocol=normalized.get("protocol"),
        event_timestamp=normalized["event_timestamp"],
        ingested_at=ingested_at,
        timestamp_is_explicit=bool(normalized.get("timestamp_is_explicit", False)),
        sensor_id=normalized.get("sensor_id"),
        capture_session_id=normalized.get("capture_session_id"),
        ground_truth_label=gt_label,
        label_provenance=provenance,
        raw_features=sanitize_json_value(normalized.get("raw_features") or {}),
        raw_payload=sanitize_json_value(normalized.get("raw_payload"))
        if normalized.get("raw_payload") is not None
        else None,
        status=status_value,
    )
    db.add(row)
    if flush:
        db.flush()
    return row, False
