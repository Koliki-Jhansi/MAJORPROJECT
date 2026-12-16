# Phase 13C-2.1 – Independent Wazuh Ingestion Security & Integrity Audit (Read-Only)

**Overall Verdict:** **`PASS` (Ready for Controlled Wazuh Integration Testing with Mocked/Offline Validation Complete)** — *Live Wazuh deployment connectivity has not been tested in this environment.*

---

## 1. Wazuh Indexer Integration — `PASS` *(with minor config-fallback note)*

- **Code References**: [wazuh_service.py:220-326](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/services/wazuh_service.py#L220-L326).
- **Verified**:
  - Uses `POST {indexer_url}/{index_pattern}/_search` (`wazuh-alerts-*`), not `/agents`.
  - `WAZUH_VERIFY_SSL` defaults to `True` (`!= "false"`); `WAZUH_CA_BUNDLE` sets custom CA path without silent TLS fallback.
  - `(connect_timeout, read_timeout)` defaults to `(5.0, 15.0)`; `since_minutes` (`1..10080`) and `limit` (`1..1000`) are bounded.
  - `Timeout`, `HTTPError`, `RequestException`, and malformed JSON/hits raise `WazuhClientError` without logging credentials or headers.
- **Minor Note**: `get_wazuh_indexer_config` falls back to `WAZUH_API_URL` if `WAZUH_INDEXER_URL` is unset; operators migrating from Wazuh Manager (`:55000`) should set `WAZUH_INDEXER_URL` explicitly (`:9200`).

---

## 2. Pagination Integrity — `PASS`

- **Code References**: [wazuh_service.py:255-326](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/services/wazuh_service.py#L255-L326), [events.py:349-407](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/api/events.py#L349-L407).
- **Verified**:
  - Deterministic sort `[{"timestamp": {"order": "asc"}}, {"_id": {"order": "asc"}}]` with `search_after` from `hit.get("sort")`.
  - Terminates cleanly on empty hits, partial page (`len(hits) < batch_size`), `bounded_limit`, or duplicate cursor (`cursor_key in seen_cursors`).
  - Repeated alerts on duplicate pages are deduplicated by `persist_network_event` via `event_uid`.

---

## 3. Offline JSON/NDJSON Ingestion — `PASS`

- **Code References**: [wazuh_service.py:130-217](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/services/wazuh_service.py#L130-L217), [events.py:240-346](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/api/events.py#L240-L346).
- **Verified**:
  - Handles JSON arrays, objects, and NDJSON; preserves original 1-based NDJSON line numbers (`malformed_json: 2`, `structurally_invalid: 3`, `invalid_or_future_timestamp: 6`).
  - Skips empty lines, enforces `65,536`-byte per-line/item limit and `max_upload_size_mb`, validates UTC/future-skew timestamps, and omits raw payloads from errors.

---

## 4. Event Mapping & Identity — `PASS`

- **Code References**: [event_persistence.py:148-198](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/services/event_persistence.py#L148-L198), [wazuh_service.py:49-117](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/services/wazuh_service.py#L49-L117).
- **Verified**:
  - Wazuh-specific UID fields (`wazuh_alert_id`, `wazuh_rule_id`, `wazuh_agent_id`) are scoped strictly to `source_type == "wazuh"`, leaving Suricata/CSV UIDs bit-for-bit unchanged.
  - Different agents sharing `alert.id` remain distinct; repeated ingestion is idempotent; client `event_uid` is ignored; missing ports/protocols remain `None`.
- **Stability Note**: `alert.id` (e.g., Wazuh `timestamp.seq`) + Indexer `_id` + `(rule.id, agent.id, timestamp)` provides strong uniqueness; alerts lacking `id`/`_id` and `timestamp` still fall back to content hashing.

---

## 5. RBAC, Data Protection & ML Separation — `PASS`

- Both `/api/events/wazuh/upload` and `/api/events/wazuh/fetch` enforce `require_ingestion_role` (`401` unauthenticated, `403` `viewer`), validate `sensor_id`/`capture_session_id`, keep `ground_truth_label=NULL` (`label_provenance="ids_alert"`), and never return Wazuh credentials.
- `rule.level` is never converted into CICIDS2017 ML features; `predict_event` on a Wazuh `1/77` feature dict explicitly flags `low_feature_coverage=True` (`1.30%`).

---

## 6. Regression, Integrity & Complete Test Suite — `PASS`

- `active_model.joblib` SHA-256 unchanged: `80249007AD4D7AB6A78584CE3E5E615A7DA2DB9B39E761C3F7F7226779BAB8DE`.
- PostgreSQL `network_events` count unchanged: `503`.
- **`.\venv\Scripts\python.exe -m pytest -v`**: **`62 passed, 0 failed, 0 skipped`** in `126.75s` (`0:02:06`).
