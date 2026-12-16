# Phase 13B-1 – Telemetry Ingestion Readiness Audit (Read-Only)

**Readiness Assessment:** **`FAIL` (Not Ready for Live/Research Telemetry Ingestion Until Phase 13B-2 Fixes Are Implemented)** — *Note: Existing legacy CSV/API ingestion and Phase 13A schema migration are `PASS` and stable, but Suricata UID/timestamp/metadata gaps, Wazuh `/agents` endpoint + `verify_ssl=false`, and missing `NetworkEvent` provenance persistence block reliable temporal telemetry collection.*

---

## 1. Existing Implementation Findings

Inspected files:
- [models.py](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/database/models.py) (`NetworkEvent` with Phase 13A columns: `ingested_at`, `timestamp_is_explicit`, `sensor_id`, `capture_session_id`, `ground_truth_label`, `label_provenance`)
- [monitoring_agent.py](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/agents/monitoring_agent.py) (`NetworkMonitoringAgent.validate_and_normalize`, `_parse_timestamp_with_origin`, `_compute_event_uid`)
- [events.py](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/api/events.py) (`POST /api/events/ingest`, `POST /api/events/upload`, `GET /api/events`, `GET /api/events/{event_id}`)
- [workflow.py](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/orchestrator/workflow.py) (`execute_and_persist_workflow` persisting `NetworkEvent` at lines 616–628)
- [suricata_service.py](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/services/suricata_service.py) (`parse_suricata_eve_records`, `load_suricata_eve_file`)
- [wazuh_service.py](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/services/wazuh_service.py) (`normalize_wazuh_alerts`, `fetch_wazuh_alerts`)

**Key Observation**: None of the three `NetworkEvent(...)` persistence sites (`events.py` `/ingest`, `events.py` `/upload`, `workflow.py`) currently pass `timestamp_is_explicit`, `ingested_at`, `sensor_id`, `capture_session_id`, `ground_truth_label`, or `label_provenance` from `normalized` into the database row.

---

## 2. Current Supported Telemetry Sources

| Source | Current Status (Verified in Code) |
|---|---|
| **CSV Upload / API Events** | Working (`POST /api/events/ingest`, `POST /api/events/upload` `.csv`); deterministic UID excluding ingestion-fallback timestamp. |
| **Suricata EVE JSON** | File/JSON upload only (`POST /api/events/upload` `.json`); supports `event_type in {None, "alert", "flow"}`; no live daemon monitoring. |
| **Wazuh** | Normalizer exists (`normalize_wazuh_alerts`), but `fetch_wazuh_alerts` queries Wazuh Manager API `GET /agents` (agent metadata, not security alerts) and defaults `WAZUH_VERIFY_SSL=false`. |
| **Zeek** | Not integrated. |

---

## 3. Suricata Integration Gaps (`suricata_service.py`)

1. **Event UID Collisions & Silent Drops**: Uses `str(rec.get("flow_id") or f"suricata-{idx}")`. Multiple EVE events (`flow` + `alert`) sharing one `flow_id` collide and drop the second event; missing `flow_id` produces `suricata-0..N`, colliding across separate uploads.
2. **Client-Trusted `event_uid`**: `monitoring_agent.py` accepts `raw_event["event_uid"]` verbatim when present, bypassing canonical content hashing.
3. **Missing Sensor & Capture Metadata**: Does not accept or propagate `sensor_id` or `capture_session_id`.
4. **Batch-Fragile Malformed Handling**: A single malformed NDJSON line or non-dict `flow`/`alert` field aborts the entire `/upload` request (`HTTP 400`) instead of isolating malformed records cleanly.
5. **Timestamp Provenance Not Persisted**: Even when Suricata provides an explicit ISO-8601 `timestamp`, `timestamp_is_explicit=True` is never propagated to `NetworkEvent`.

---

## 4. Wazuh Integration Gaps (`wazuh_service.py`)

1. **Wrong Endpoint**: `fetch_wazuh_alerts` calls `GET {WAZUH_API_URL}/agents` on Wazuh Manager API (`:55000`), which lists enrolled agents—not alerts. Security alerts reside in **Wazuh Indexer (OpenSearch)** (`POST /wazuh-alerts-*/_search`) or must be pushed via a forwarder/webhook.
2. **Insecure SSL Default**: `WAZUH_VERIFY_SSL` defaults to `"false"`; must default to `"true"` with optional CA bundle path.
3. **Weak Fallback UID & Missing Context**: Uses `alert.get("id") or f"wazuh-{idx}"` and omits `agent.id`, `agent.name`, `rule.id`, and `rule.groups` (needed for SSH/FTP auth-failure correlation).

---

## 5. Timestamp & Metadata Contract (Target Rules)

| Field | Contract Rule |
|---|---|
| `event_timestamp` | Original UTC sensor timestamp when explicitly provided and valid; never claim ingestion fallback time is original event time. |
| `ingested_at` | Always server-generated `datetime.now(timezone.utc)` at ingestion. |
| `timestamp_is_explicit` | `TRUE` **only** when a valid explicit source timestamp was parsed; `FALSE` on ingestion-time fallback (e.g., timeless CSVs). |
| `sensor_id` | Validated alphanumeric/hyphen/underscore sensor identifier (`^[a-zA-Z0-9._-]{1,64}$`), `NULL` for legacy/unattributed CSVs. |
| `capture_session_id` | Validated capture/experiment session identifier (`^[a-zA-Z0-9._-]{1,64}$`), `NULL` when absent. |
| `ground_truth_label` | **`NULL` by default**; populated only via explicit verified labeling, never inferred from IDS alerts or ML predictions. |
| `label_provenance` | `ids_alert` (Suricata/Wazuh alert metadata), `ground_truth` / `analyst_verified`, `ml_prediction`, or `NULL`. |

---

## 6. Security & Reliability Risks

1. **Broad Ingestion Auth**: `POST /api/events/ingest` and `/upload` allow any authenticated user (`get_current_user`), not restricted to `admin`/`analyst`/`sensor` roles.
2. **No Rate Limiting**: Bulk `/upload` or `/ingest` floods could exhaust DB connections or skew temporal windows.
3. **Timestamp Drift / Spoofing**: No upper bound on future `event_timestamp` skew relative to `ingested_at` (allowing future-window poisoning).
4. **UID Spoofing**: Trusting client-supplied `event_uid` allows bypassing duplicate checks or colliding with existing records.
5. **Error & IP Protection**: Ensure `sanitize_exception` wraps ingestion errors and never log raw external IPs or Wazuh credentials.

---

## 7. Proposed Implementation Architecture & Ordered Phase 13B-2 Tasks

### Architecture
`Suricata EVE / API / CSV` → `suricata_service` / `NetworkMonitoringAgent` (canonical server-side SHA-256 `event_uid`, explicit timestamp validation + drift check, `timestamp_is_explicit`, `sensor_id`, `capture_session_id`, `label_provenance`) → `events.py` & `workflow.py` (persist all Phase 13A columns) → `PostgreSQL network_events`.

### Ordered Phase 13B-2 Tasks
1. **Update `monitoring_agent.py`**: Propagate `timestamp_is_explicit`, `sensor_id`, `capture_session_id`, `label_provenance` (`ground_truth_label=None` unless verified), always compute canonical `event_uid` server-side for telemetry (or verify hash), and validate `sensor_id` / `capture_session_id` format + future timestamp drift.
2. **Harden `suricata_service.py`**: Compute canonical UID from `(source_type, sensor_id, event_type, flow_id, timestamp, 5-tuple, signature_id)`, safely guard malformed records/optional fields, and set `label_provenance="ids_alert"` when `alert` is present.
3. **Update `events.py` & `workflow.py`**: Persist all Phase 13A `NetworkEvent` fields in `/ingest`, `/upload`, and `execute_and_persist_workflow`; restrict ingestion to authorized roles (`admin`/`analyst`); add lightweight per-request validation/malformed-record reporting.
4. **Fix `wazuh_service.py` (Offline-Tested, No External Calls)**: Default `WAZUH_VERIFY_SSL=true`, update `fetch_wazuh_alerts` to target Wazuh Indexer `_search` with cursor/pagination support, and enrich `normalize_wazuh_alerts` with `agent.id`, `rule.id`, `rule.groups`, and canonical UID.

---

## 8. Required Tests & Acceptance Criteria for Phase 13B-2

- Valid Suricata `flow` and `alert` events persist `timestamp_is_explicit=True`, `ingested_at >= event_timestamp` (or within allowed drift), `sensor_id`, `capture_session_id`, and `ground_truth_label=None`.
- Shared `flow_id` (`flow` + `alert`) produces **distinct** `event_uid` values; identical events deduplicate cleanly.
- Invalid timestamps / missing optional fields / malformed NDJSON lines are handled safely without crashing or falsely setting `timestamp_is_explicit=True`.
- Future timestamp skew beyond threshold is rejected (`400`/`422`).
- Wazuh `normalize_wazuh_alerts` and `fetch_wazuh_alerts` (mocked) enforce `verify=True` by default and target `_search`.
- Legacy CSV upload (`timestamp_is_explicit=False`) and all 49 existing backend tests continue to pass (`0` regressions).

---

## Recommended Phase 13B-2 Scope

Implement **Tasks 1–4** above (without enabling live daemon monitoring or altering existing 503 PostgreSQL rows or ML models) and verify with unit/integration tests against isolated SQLite + mocked Wazuh responses.
