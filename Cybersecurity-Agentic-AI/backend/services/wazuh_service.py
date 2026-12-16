"""Hardened Wazuh Indexer alert retrieval and offline JSON/NDJSON normalizer."""

from __future__ import annotations

import ipaddress
import json
import logging
import os
from typing import Any

import requests

from security.sanitizer import sanitize_exception

logger = logging.getLogger("cybersecurity_soc.wazuh")

MAX_WAZUH_LINE_BYTES = 65_536
MAX_WAZUH_ERRORS_REPORTED = 50


class WazuhClientError(RuntimeError):
    """Safe, secret-redacted error raised on Wazuh Indexer retrieval failures."""


def _is_valid_ip(value: Any) -> bool:
    if not isinstance(value, str) or not value.strip():
        return False
    try:
        ipaddress.ip_address(value.strip())
        return True
    except ValueError:
        return False


def _parse_optional_port(value: Any) -> tuple[int | None, bool]:
    """Parse optional port without fabricating values. Returns (port_or_none, is_valid)."""
    if value is None or (isinstance(value, str) and value.strip() == ""):
        return None, True
    if isinstance(value, bool):
        return None, False
    try:
        port = int(value) if isinstance(value, int) else int(str(value).strip())
        return (port, True) if 0 <= port <= 65535 else (None, False)
    except (TypeError, ValueError):
        return None, False


def _extract_wazuh_alert(alert: dict[str, Any]) -> tuple[dict[str, Any] | None, str | None]:
    """Validate and normalize one Wazuh alert JSON object without fabricating ML features."""
    rule = alert.get("rule")
    if rule is not None and not isinstance(rule, dict):
        return None, "structurally_invalid"
    rule = rule or {}

    data = alert.get("data")
    if data is not None and not isinstance(data, dict):
        return None, "structurally_invalid"
    data = data or {}

    agent = alert.get("agent")
    if agent is not None and not isinstance(agent, dict):
        return None, "structurally_invalid"
    agent = agent or {}

    # Require minimal Wazuh alert structure (rule metadata or id/timestamp)
    if not rule and not alert.get("id") and not alert.get("_id"):
        return None, "structurally_invalid"

    raw_src_ip = data.get("srcip")
    if raw_src_ip is not None and str(raw_src_ip).strip() != "":
        if not _is_valid_ip(str(raw_src_ip)):
            return None, "structurally_invalid"
        src_ip = str(raw_src_ip).strip()
    else:
        src_ip = "0.0.0.0"

    raw_dst_ip = data.get("dstip") or agent.get("ip")
    if raw_dst_ip is not None and str(raw_dst_ip).strip() != "":
        if not _is_valid_ip(str(raw_dst_ip)):
            return None, "structurally_invalid"
        dst_ip = str(raw_dst_ip).strip()
    else:
        dst_ip = "0.0.0.0"

    src_port, src_port_ok = _parse_optional_port(data.get("srcport"))
    dst_port, dst_port_ok = _parse_optional_port(data.get("dstport"))
    if not (src_port_ok and dst_port_ok):
        return None, "structurally_invalid"

    raw_proto = data.get("protocol")
    if raw_proto is not None and (not isinstance(raw_proto, str) or not raw_proto.strip()):
        return None, "structurally_invalid"
    protocol = str(raw_proto).strip().upper() if raw_proto else None

    # Do NOT fabricate CICIDS2017 flow features or treat rule.level as an ML flow feature
    features: dict[str, Any] = {}
    if dst_port is not None:
        features["Destination Port"] = dst_port

    alert_ts = alert.get("timestamp") or alert.get("@timestamp")
    payload_copy = dict(alert)

    return (
        {
            "source_type": "wazuh",
            "source_ip": src_ip,
            "destination_ip": dst_ip,
            "source_port": src_port,
            "destination_port": dst_port,
            "protocol": protocol,
            "event_timestamp": alert_ts,
            "label_provenance": "ids_alert",
            "raw_features": features,
            "raw_payload": payload_copy,
        },
        None,
    )


def normalize_wazuh_alerts(alerts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Normalize valid Wazuh alert JSON objects into MonitoringAgent-compatible dicts."""
    normalized: list[dict[str, Any]] = []
    for alert in alerts:
        if not isinstance(alert, dict):
            continue
        item, err = _extract_wazuh_alert(alert)
        if err is None and item is not None:
            normalized.append(item)
    return normalized


def parse_wazuh_upload_text(
    text_content: str,
    max_records: int = 5000,
    max_line_bytes: int = MAX_WAZUH_LINE_BYTES,
) -> dict[str, Any]:
    """Parse Wazuh alert JSON (array/object) or NDJSON line-by-line with malformed-line isolation."""
    events: list[dict[str, Any]] = []
    event_line_numbers: list[int] = []
    errors: list[dict[str, Any]] = []
    counts = {
        "total_lines": 0,
        "empty_lines_skipped": 0,
        "malformed_json_count": 0,
        "structurally_invalid_count": 0,
        "line_length_exceeded_count": 0,
    }

    def _record_error(line_no: int, category: str) -> None:
        if len(errors) < MAX_WAZUH_ERRORS_REPORTED:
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
            ev, err = _extract_wazuh_alert(item)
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
            ev, err = _extract_wazuh_alert(obj)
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


def get_wazuh_indexer_config() -> dict[str, Any]:
    """Read Wazuh Indexer configuration from environment with secure TLS defaults."""
    enabled = os.getenv("WAZUH_ENABLED", "false").strip().lower() == "true"
    indexer_url = (
        os.getenv("WAZUH_INDEXER_URL")
        or os.getenv("WAZUH_API_URL")
        or "https://localhost:9200"
    ).strip().rstrip("/")
    index_pattern = os.getenv("WAZUH_INDEXER_INDEX", "wazuh-alerts-*").strip() or "wazuh-alerts-*"
    user = os.getenv("WAZUH_API_USER", "").strip()
    password = os.getenv("WAZUH_API_PASSWORD", "")
    # TLS certificate verification is ENABLED by default
    verify_ssl = os.getenv("WAZUH_VERIFY_SSL", "true").strip().lower() != "false"
    ca_bundle = os.getenv("WAZUH_CA_BUNDLE", "").strip() or None
    connect_timeout = float(os.getenv("WAZUH_CONNECT_TIMEOUT", "5.0"))
    read_timeout = float(os.getenv("WAZUH_READ_TIMEOUT", "15.0"))

    return {
        "enabled": enabled,
        "indexer_url": indexer_url,
        "index_pattern": index_pattern,
        "user": user,
        "password": password,
        "verify": ca_bundle if (verify_ssl and ca_bundle) else verify_ssl,
        "verify_ssl": verify_ssl,
        "ca_bundle": ca_bundle,
        "timeout": (connect_timeout, read_timeout),
    }


def fetch_wazuh_alerts(
    limit: int = 50,
    since_minutes: int = 60,
    page_size: int = 100,
) -> list[dict[str, Any]]:
    """Retrieve security alerts from Wazuh Indexer (_search) using bounded search_after pagination."""
    cfg = get_wazuh_indexer_config()
    if not cfg["enabled"]:
        raise RuntimeError("Wazuh integration is disabled (WAZUH_ENABLED=false).")

    bounded_limit = max(1, min(int(limit), 1000))
    bounded_page = max(1, min(int(page_size), 500, bounded_limit))
    bounded_minutes = max(1, min(int(since_minutes), 10_080))
    search_url = f"{cfg['indexer_url']}/{cfg['index_pattern']}/_search"

    collected: list[dict[str, Any]] = []
    search_after: list[Any] | None = None
    seen_cursors: set[tuple[Any, ...]] = set()

    while len(collected) < bounded_limit:
        remaining = bounded_limit - len(collected)
        batch_size = min(bounded_page, remaining)
        query_body: dict[str, Any] = {
            "size": batch_size,
            "query": {
                "range": {
                    "timestamp": {
                        "gte": f"now-{bounded_minutes}m",
                    }
                }
            },
            "sort": [
                {"timestamp": {"order": "asc"}},
                {"_id": {"order": "asc"}},
            ],
        }
        if search_after is not None:
            query_body["search_after"] = search_after

        try:
            resp = requests.post(
                search_url,
                json=query_body,
                auth=(cfg["user"], cfg["password"]) if cfg["user"] else None,
                verify=cfg["verify"],
                timeout=cfg["timeout"],
            )
            resp.raise_for_status()
            payload = resp.json()
        except requests.Timeout as exc:
            logger.warning("Wazuh Indexer request timed out.")
            raise WazuhClientError("Wazuh Indexer request timed out.") from exc
        except requests.HTTPError as exc:
            status_code = exc.response.status_code if exc.response is not None else "unknown"
            logger.warning("Wazuh Indexer HTTP error status=%s", status_code)
            raise WazuhClientError(f"Wazuh Indexer HTTP error (status={status_code}).") from exc
        except (requests.RequestException, ValueError) as exc:
            logger.warning("Wazuh Indexer error: %s", sanitize_exception(exc))
            raise WazuhClientError(f"Wazuh Indexer request failed ({type(exc).__name__}).") from exc

        if not isinstance(payload, dict) or not isinstance(payload.get("hits"), dict):
            raise WazuhClientError("Malformed Wazuh Indexer response: missing hits object.")

        hits = payload["hits"].get("hits")
        if not isinstance(hits, list):
            raise WazuhClientError("Malformed Wazuh Indexer response: hits.hits must be a list.")

        if not hits:
            break

        last_sort: list[Any] | None = None
        for hit in hits:
            if not isinstance(hit, dict):
                continue
            source = hit.get("_source")
            if isinstance(source, dict):
                merged = dict(source)
                if hit.get("_id") and "id" not in merged:
                    merged["_id"] = hit["_id"]
                collected.append(merged)
            sort_vals = hit.get("sort")
            if isinstance(sort_vals, list) and sort_vals:
                last_sort = sort_vals

        if len(hits) < batch_size or last_sort is None:
            break

        cursor_key = tuple(last_sort)
        if cursor_key in seen_cursors:
            # Guard against duplicate-page loops from misbehaving Indexer responses
            break
        seen_cursors.add(cursor_key)
        search_after = last_sort

    return normalize_wazuh_alerts(collected[:bounded_limit])
