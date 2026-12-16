# Phase 13B-2B – Suricata EVE Telemetry Ingestion Hardening Report

**Status:** Implemented & Verified (`57 passed, 0 failed, 0 skipped` across complete backend `pytest` suite).

---

## 1. Modified & Created Files

- **Modified**:
  - [suricata_service.py](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/services/suricata_service.py) — replaced bare `flow_id` / `suricata-{idx}` UID logic with validated `parse_suricata_upload_text` and `_extract_eve_record` (IPv4/IPv6 validation, port `0..65535` validation, protocol/type checks, `64 KB` NDJSON line limit, malformed-line isolation, and `label_provenance="ids_alert"` for `alert` events).
  - [events.py](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/api/events.py) — updated `/api/events/upload` `.json` branch to use `parse_suricata_upload_text`, validate `sensor_id` and `capture_session_id` upfront, isolate per-record timestamp errors, and return structured parsing/error counts without exposing raw payloads.
- **Created**:
  - [test_suricata_hardening.py](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/tests/test_suricata_hardening.py) — covers all 20 Suricata hardening, timestamp, identity, RBAC, and limit scenarios.

---

## 2. Supported Event Types, Identity & Reprocessing

- **Supported `event_type` values**: `alert`, `flow`, and legacy `None`; unsupported types (e.g., `stats`, `dns`, `http`) are isolated and counted in `unsupported_event_type_count` rather than misclassified.
- **Canonical Server-Side Event Identity**: Computed via `event_persistence.compute_canonical_event_uid` over `(source_type, sensor_id, capture_session_id, event_type, flow_id, signature_id, 5-tuple, canonical raw_features, and explicit UTC event_timestamp)`.
  - `flow` and `alert` sharing the same `flow_id` remain distinct.
  - Different `sensor_id` or `capture_session_id` values remain isolated.
  - Client-supplied `event_uid` and file line indices are never trusted for identity.
  - **Reprocessing**: Re-uploading the same file with the same `sensor_id` and `capture_session_id` is idempotent (`duplicates_skipped`); changing `capture_session_id` isolates a new session.
  - **Insufficient-Field Limitation**: Timeless EVE records lacking `timestamp`, `flow_id`, and distinct counters share the same canonical hash and collapse on duplicate submission.

---

## 3. Malformed NDJSON, Timestamps & Security Controls

- **Malformed NDJSON Isolation**: Empty/whitespace lines are skipped (`empty_lines_skipped`); lines exceeding `65,536` bytes (`line_too_long`), invalid JSON (`malformed_json`), structurally invalid records (`structurally_invalid`), unsupported types (`unsupported_event_type`), and bad/future timestamps (`invalid_or_future_timestamp`) are isolated per line and reported by `{line_number, category}` without exposing raw payloads.
- **Timestamps**: Valid timezone-aware timestamps normalize to UTC (`timestamp_is_explicit=True`); missing or naive timestamps set `timestamp_is_explicit=False` (`event_timestamp=ingested_at`); invalid or `> +300s` future-skewed timestamps are rejected per record.
- **Security**: `require_ingestion_role` (`admin`, `analyst`, `sensor`; `403` `viewer`), `max_upload_size_mb` (`413`), `max_rows` (`1..5000`), `MAX_NDJSON_LINE_BYTES` (`65536`), and caller-supplied `ground_truth_label` stripping.

---

## 4. Complete Backend Test Results

Executed `.\venv\Scripts\python.exe -m pytest -v`:
- **`57 passed, 0 failed, 0 skipped` in `111.10s` (`0:01:51`)**.

---

## 5. Known Limitations

- Live Suricata daemon tailing, Wazuh Indexer `_search`, and per-sensor rate limiting remain out of scope for Phase 13B-2B.
- Suricata EVE JSON events populate `7` numeric flow/alert features (`71` of `77` CICIDS2017 XGBoost features remain imputed if routed to ML inference).
