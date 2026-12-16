# Phase 13B-2A.1 – Event Persistence Integrity Audit (Read-Only)

**Overall Verdict:** **`FAIL` (2 High-Priority Security/Integrity Gaps Found in Alternate Path & Provenance Trust)** — *Core `event_persistence.py` timestamp, server-side UID, and `/api/events/*` guards are solid, but an alternate ingestion path (`POST /api/agents/run`) and client-supplied `label_provenance` trust create bypass risks that should be patched before Phase 13B-2B.*

---

## 1. Timestamp Integrity — `CONDITIONAL PASS`

- **Verified Controls**:
  - `ingested_at = datetime.now(timezone.utc)` is generated strictly server-side ([event_persistence.py:86](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/services/event_persistence.py#L86)).
  - `timestamp_is_explicit=True` is set only when a non-empty, valid timestamp is parsed ([event_persistence.py:88-122](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/services/event_persistence.py#L88-L122)).
  - Aware timestamps are converted to UTC via `.astimezone(timezone.utc)` before the `+300s` future-skew comparison ([event_persistence.py:109-120](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/services/event_persistence.py#L109-L120)).
- **Risk**:
  - **Timezone-naive strings/datetimes silently become UTC** (`parsed.replace(tzinfo=timezone.utc)`, `event_persistence.py:95, 112`). Unknown local-time offsets (e.g., `+05:30` exported without offset) will be misrecorded as UTC and could trigger false future-skew rejections or skewed temporal windows.
- **Recommended Fix**: For `timestamp_is_explicit=True` sensor telemetry, require timezone-aware ISO-8601 timestamps (or treat naive timestamps as `timestamp_is_explicit=False` / require explicit `source_timezone`).

---

## 2. Ground-Truth Integrity — `FAIL`

- **Verified Controls**:
  - `EventIngestRequest` ([events.py:25-39](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/api/events.py#L25-L39)) does not accept `ground_truth_label` or `label_provenance`, and ML predictions never write to `ground_truth_label`.
- **Identified Vulnerability**:
  - `NetworkMonitoringAgent.validate_and_normalize` ([monitoring_agent.py:139-142](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/agents/monitoring_agent.py#L139-L142)) reads `raw_event.get("ground_truth_label")` and `raw_event.get("label_provenance")` directly from `raw_event`.
  - Any authenticated user calling `POST /api/agents/run` with `raw_event={"ground_truth_label": "BENIGN", "label_provenance": "ground_truth", ...}` (or uploading a CSV with `ground_truth_label` and `label_provenance` columns to `POST /api/events/upload`) can self-assert verified ground-truth labels without independent evidence or admin verification!
- **Recommended Fix**: Ignore/strip `ground_truth_label` and `label_provenance="ground_truth"`/`"analyst_verified"` during all ingestion endpoints; populate verified labels only via a dedicated admin-only verification endpoint with audit logging.

---

## 3. Event Identity Integrity — `CONDITIONAL PASS`

- **Verified Controls**:
  - `compute_canonical_event_uid` ([event_persistence.py:148-181](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/services/event_persistence.py#L148-L181)) is server-generated and ignores client-supplied `event_uid` on external ingestion ([monitoring_agent.py:182](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/agents/monitoring_agent.py#L182)).
  - Distinct `sensor_id`, `capture_session_id`, `event_type` (`flow` vs `alert`), and `signature_id` produce distinct UIDs even on shared `flow_id`.
  - `execute_workflow_for_existing_event` sets `preserve_existing_uid=True` ([workflow.py:567](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/orchestrator/workflow.py#L567)) so pre-existing DB UIDs remain intact.
- **Limitation**:
  - Timeless CSV deduplication (`timestamp_is_explicit=False`) excludes `event_timestamp` from the UID hash, which preserves re-upload idempotency but collapses legitimately repeated flows that share identical 77-feature values.

---

## 4. Authorization — `FAIL`

- **Verified Controls**: `POST /api/events/ingest` and `POST /api/events/upload` enforce `require_ingestion_role` (`admin`, `analyst`, `sensor`; `403` for `viewer`).
- **Identified Bypass**:
  - **`POST /api/agents/run`** ([agents.py:50-77](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/api/agents.py#L50-L77)) uses `Depends(get_current_user)` rather than `require_ingestion_role` and calls `execute_and_persist_workflow`, allowing a `viewer` role to persist a `NetworkEvent` even though `/api/events/ingest` returns `403`.
- **Recommended Fix**: Require `require_ingestion_role` on `POST /api/agents/run` (at minimum when `raw_event` is provided).

---

## 5. Test Coverage Review — `CONDITIONAL PASS`

- [test_event_persistence_hardening.py](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/tests/test_event_persistence_hardening.py) covers `/ingest`, `/upload`, `execute_and_persist_workflow`, timestamp modes, UID spoofing, shared `flow_id`, sensor/session isolation, and `viewer` `403` on `/ingest`.
- **Missing Negative Tests**:
  1. `viewer` RBAC check on `POST /api/agents/run` with `raw_event`.
  2. Client attempting to inject `ground_truth_label` + `label_provenance="ground_truth"` via `/api/agents/run` or CSV `/upload`.
  3. `/api/events/upload?run_workflow=true` metadata persistence check.
