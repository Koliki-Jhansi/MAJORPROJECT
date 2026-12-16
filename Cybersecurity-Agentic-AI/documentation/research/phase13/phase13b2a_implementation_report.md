# Phase 13B-2A – Shared Network Event Persistence Hardening Report

**Status:** Implemented & Verified (`53 passed, 0 failed, 0 skipped` across complete backend `pytest` suite).

---

## 1. Modified & Created Files

- **Created**:
  - [event_persistence.py](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/services/event_persistence.py) — shared timestamp validation, metadata/provenance validation, server-side canonical SHA-256 `event_uid`, RBAC dependency (`require_ingestion_role`), and idempotent `persist_network_event`.
  - [test_event_persistence_hardening.py](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/tests/test_event_persistence_hardening.py) — isolated tests covering `/ingest`, `/upload`, `execute_and_persist_workflow`, timestamps, UID spoofing, shared `flow_id`, sensor/session isolation, and RBAC.
- **Modified**:
  - [monitoring_agent.py](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/agents/monitoring_agent.py) — delegates timestamp/metadata validation and canonical `event_uid` generation to `event_persistence.py`.
  - [events.py](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/api/events.py) — `/ingest`, `/upload`, `list_events`, and `get_event_detail` now enforce `require_ingestion_role`, propagate `sensor_id` and `capture_session_id`, and persist/expose all Phase 13A metadata via `persist_network_event`.
  - [state.py](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/orchestrator/state.py) & [workflow.py](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/orchestrator/workflow.py) — `execute_and_persist_workflow` uses `persist_network_event`; `execute_workflow_for_existing_event` sets `preserve_existing_uid=True` so pre-existing DB UIDs remain intact during batch reprocessing.

---

## 2. Key Implementation Decisions

1. **Timestamp & Provenance Contract**:
   - Missing timestamps set `timestamp_is_explicit=False` and `event_timestamp=ingested_at` (never claiming ingestion time is original event time).
   - Naive timestamps are normalized as UTC (`timestamp_is_explicit=True`); aware timestamps are converted to UTC.
   - Malformed timestamps and timestamps exceeding `+300s` future skew are rejected (`422 Unprocessable Entity`).
   - `ground_truth_label` remains `None` unless `label_provenance` is `ground_truth` or `analyst_verified`.
2. **Server-Side Canonical `event_uid`**:
   - Client-supplied `event_uid` is ignored during external ingestion; canonical SHA-256 is computed over `(source_type, sensor_id, capture_session_id, event_type, flow_id, signature_id, 5-tuple, canonical raw_features, and explicit event_timestamp if timestamp_is_explicit)`.
   - Shared Suricata `flow_id` across `flow` and `alert` events produces distinct `event_uid` values; distinct sensors/sessions produce distinct `event_uid` values; timeless CSVs remain deterministically deduplicated.
3. **RBAC**:
   - `require_ingestion_role` restricts `/ingest` and `/upload` to `admin`, `analyst`, and `sensor` roles (`401` unauthenticated, `403` `viewer`).

---

## 3. Complete Backend Test Results

Executed `.\venv\Scripts\python.exe -m pytest -v`:
- **`53 passed, 0 failed, 0 skipped` in `109.47s` (`0:01:49`)**.

---

## 4. Remaining Limitations (Scoped to Future Phases)

- `suricata_service.py` and `wazuh_service.py` parsers were intentionally not rewritten in Phase 13B-2A (e.g., per-line malformed NDJSON isolation and Wazuh Indexer `_search` remain for Phase 13B-2B).
- Per-sensor API rate limiting and live daemon monitoring are not yet enabled.
