# Phase 12G – Telemetry Integration Implementation Readiness and Migration Plan

**Status:** Strictly Read-Only Planning Document (no code modified, no migrations executed, no external connections, no telemetry collected).

---

## 1. Suricata EVE JSON Integration Plan (`suricata_service.py`)

Current `parse_suricata_eve_records` ([suricata_service.py](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/services/suricata_service.py#L8-L39)) handles `event_type in {None, "alert", "flow"}`, but has UID collision and missing-field risks. Planned improvements:
- **Stable Canonical `event_uid`**: Compute `sha256` over `(source_type, sensor_id, event_type, flow_id, timestamp, src_ip, src_port, dest_ip, dest_port, proto, alert.signature_id)` — eliminating collisions between `flow` and `alert` events sharing a `flow_id`, and eliminating `suricata-{idx}` cross-upload collisions.
- **Resilient Field Extraction**: Safely handle optional/missing `flow`, `alert`, `src_port`, `dest_port`, and `proto` without assuming every EVE record contains all keys.
- **Explicit Timestamp & Metadata**: Parse ISO-8601 timestamps (including `+0000` offsets), set `timestamp_is_explicit=True` only when valid, and attach `sensor_id` and `capture_session_id`.
- **Replay & Malformed Protection**: Reject malformed JSON lines cleanly, enforce server-side `event_uid` generation, and validate `event_timestamp` drift against `ingested_at`.

---

## 2. Wazuh Integration Plan (`wazuh_service.py`)

Current `fetch_wazuh_alerts` ([wazuh_service.py](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/services/wazuh_service.py#L42-L74)) queries `GET /agents` on Wazuh Server (`:55000`) and defaults `WAZUH_VERIFY_SSL=false`.
- **Correct Alert Retrieval**: Security alerts live in the **Wazuh Indexer (OpenSearch)** (`POST /wazuh-alerts-*/_search`), not `/agents`, or can be pushed from Wazuh Manager/Filebeat to the backend ingestion API.
- **Security & Pagination**: Default `WAZUH_VERIFY_SSL=true` with CA bundle support; use `search_after` + `@timestamp` cursor pagination; deduplicate by Wazuh `id` + `agent.id` + `timestamp`.
- **Host & Auth-Failure Context**: Map `agent.id`/`agent.name`, `rule.id`, `rule.groups` (e.g., `authentication_failed`, `sshd`, `ftp`), and `data.srcip`/`data.srcport`/`data.dstport`, preserving `label_provenance='ids_alert'`.

---

## 3. Database Migration Plan (`NetworkEvent`)

Because `backend/` does **not** use Alembic (`database/init_db.py` calls `Base.metadata.create_all`), an explicit SQL migration (or Alembic adoption) is required.

### Proposed Backward-Compatible Columns on `network_events`
1. `ingested_at` (`TIMESTAMPTZ NOT NULL DEFAULT NOW()`) — backfilled to `created_at` for existing 503 rows.
2. `timestamp_is_explicit` (`BOOLEAN NOT NULL DEFAULT FALSE`) — `FALSE` for existing 503 rows (since Phase 12E proved they used ingestion-time fallback), `TRUE` for genuine sensor events.
3. `sensor_id` (`VARCHAR(64) NULL`, indexed) — nullable so all 503 legacy rows remain valid.
4. `capture_session_id` (`VARCHAR(64) NULL`, indexed) — isolates capture days/sessions.
5. `ground_truth_label` (`VARCHAR(64) NULL`) — verified benign/attack label for research.
6. `label_provenance` (`VARCHAR(32) NULL`) — `ground_truth` | `analyst_verified` | `ids_alert` | `ml_prediction`.

**Recommended Composite Indexes**:
- `(capture_session_id, event_timestamp)` for causal day-bounded window queries.
- `(source_ip, event_timestamp)` and `(destination_ip, destination_port, event_timestamp)` for rolling-window aggregation.

---

## 4. Testing Plan

Detailed 12-case test matrix (`T01`–`T12`) is recorded in [phase12g_implementation_test_matrix.json](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/documentation/research/phase12/phase12g_implementation_test_matrix.json), covering valid Suricata `flow`/`alert` events, missing optional fields, invalid timestamps, deduplication, `flow_id` UID collision resistance, replay/drift protection, Wazuh auth-failure normalization, legacy CSV & 503-row backward compatibility, and auth/RBAC/rate-limiting.

---

## 5. Staged Implementation Sequence & Rollback

1. **Backup First**: Take a full PostgreSQL dump (`pg_dump`) before any schema change.
2. **Stage A – Schema & Migration**: Add the 6 nullable/defaulted columns + indexes; verify all 503 existing rows remain readable. *Rollback*: `ALTER TABLE network_events DROP COLUMN IF EXISTS ...` or restore `pg_dump`.
3. **Stage B – Suricata Parser Improvements**: Fix canonical `event_uid`, optional field handling, and explicit timestamp parsing in `suricata_service.py`.
4. **Stage C – Secure Ingestion API**: Add sensor role/auth, server-side `event_uid` enforcement, timestamp-drift checks, and rate limiting in `events.py`.
5. **Stage D – Wazuh Alert Correction**: Point `wazuh_service.py` to Wazuh Indexer `_search` (or push webhook) with `verify_ssl=True` default.
6. **Stage E – Integration & Regression Testing**: Execute `T01`–`T12` + existing `pytest` suite in isolated SQLite/test DB.
7. **Stage F – Controlled Telemetry Collection**: Collect multi-day (`>= 7` days) isolated lab/SOC Suricata + Wazuh telemetry with verified attack-injection windows.
8. **Stage G – Temporal Feature Engineering**: Compute causal `[t - W, t]` backward-window features reset at `capture_session_id` / day boundaries.
9. **Stage H – Independent Experimental Evaluation**: Evaluate unseen-day and unseen-attack-family recall vs. Phase 11B (`0.1446%`) and Phase 12B (`0.0%`) baselines.
