# Phase 13B-2B.1 – Independent Suricata Ingestion Integrity Audit (Read-Only)

**Readiness Verdict:** **`CONDITIONAL PASS` — Ready for Controlled Research Telemetry Collection (Temporal/Session Aggregation & Ingestion), NOT Recommended for Standalone Single-Flow CICIDS2017 XGBoost Inference Without Feature-Coverage Flagging.**

---

## 1. Event Identity Audit — `PASS` *(with documented timeless-record caveat)*

- **Code References**: [event_persistence.py:49-60, 153-186](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/services/event_persistence.py#L49-L60), [suricata_service.py:86-114](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/services/suricata_service.py#L86-L114).
- **Verified**:
  - `flow` and `alert` events sharing the same `flow_id` remain distinct via `event_type` and `alert.signature_id` in `compute_canonical_event_uid`.
  - Different `sensor_id` and `capture_session_id` values remain isolated; reprocessing the same session is idempotent (`duplicates_skipped`).
  - `canonicalize_value` sorts dict keys recursively and converts `NaN`/`Inf` to `None` deterministically; `event_timestamp` is normalized to UTC when `timestamp_is_explicit=True`.
  - Client-supplied `event_uid` is ignored (`monitoring_agent.py:182`).
- **Remaining Risk**: Timeless records lacking `timestamp`, `flow_id`, and differing counters collapse if identical (`timestamp_is_explicit=False`).

---

## 2. NDJSON Reliability Audit — `CONDITIONAL PASS`

- **Code References**: [suricata_service.py:128-193](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/services/suricata_service.py#L128-L193), [events.py:148-181](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/api/events.py#L148-L181).
- **Verified**:
  - Malformed JSON lines, structurally invalid IPs/ports/types, unsupported `event_type` values (`stats`, etc.), and oversized lines (`> 65,536` bytes) are isolated without aborting valid records.
  - Empty/whitespace lines are skipped (`empty_lines_skipped`); error summaries emit only `{line_number, category}` (no raw payloads).
- **Identified Minor Defects**:
  1. **Timestamp Error Line Numbering (`events.py:165-177`)**: `timestamp_rejected_count` iterates `enumerate(parsed_report["events"], start=1)`, so `line_number` for `invalid_or_future_timestamp` reflects valid-event index rather than original NDJSON line number when earlier lines were skipped/malformed.
  2. **JSON-Array Element Length (`suricata_service.py:143-159`)**: `max_line_bytes` is enforced per NDJSON line, not per item in a JSON `[...]` array (bounded instead by `max_upload_size_mb`).

---

## 3. Database & Partial-Upload Behavior — `PASS` *(with `run_workflow=True` note)*

- **Code References**: [events.py:185-228](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/api/events.py#L185-L228).
- **Verified**:
  - When `run_workflow=False` (default bulk telemetry mode), all valid events are flushed/committed in a single transaction; any `SQLAlchemyError` triggers `db.rollback()`, leaving the capture session clean and retries idempotent.
  - Response clearly separates `parsed_records`, `inserted`, `duplicates_skipped`, `timestamp_rejected_count`, and parser rejection counts.
- **Note**: When `run_workflow=True`, `execute_and_persist_workflow` commits per-event, so a later DB error leaves earlier valid events committed (retries remain idempotent via `event_uid`).

---

## 4. Timestamp & Sensor Integrity — `PASS`

- **Code References**: [event_persistence.py:63-125](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/services/event_persistence.py#L63-L125), [events.py:130-137](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/api/events.py#L130-L137).
- **Verified**:
  - Timezone-aware timestamps normalize to UTC (`timestamp_is_explicit=True`); naive or missing timestamps set `timestamp_is_explicit=False`.
  - Future timestamps `> +300s` are rejected per record.
  - `sensor_id` and `capture_session_id` come from validated API parameters (`[A-Za-z0-9._:-]{1,64}`), never copied from uploaded EVE JSON contents.
- **Remaining Risk**: Authenticated `analyst` users are not yet bound to specific `sensor_id` allowlists.

---

## 5. ML Feature Integrity — `FAIL (Incomplete-Feature Transparency Gap)`

- **Code References**: [suricata_service.py:68-76](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/services/suricata_service.py#L68-L76), [predict.py:60-120](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/ml/predict.py#L60-L120).
- **Findings**:
  - Suricata EVE populates `7` `raw_features` keys: `Destination Port`, `Flow Duration`, `Total Fwd Packets`, `Total Backward Packets`, `Total Length of Fwd Packets`, `Total Length of Bwd Packets`, and `Suricata Severity` (not in the 77 CICIDS2017 features).
  - Thus **only `6 / 77` CICIDS2017 features** are populated (`71 / 77` are `NaN` and median-imputed by `SimpleImputer` in `predict_event`).
  - `predict_event` does **not** return `imputed_feature_count` or `feature_coverage_ratio`, so incomplete-feature predictions are indistinguishable in schema from full `77/77` CICIDS2017 inference.
- **Recommended Fix**: Add `populated_feature_count`, `imputed_feature_count`, and `low_feature_coverage` warning flag to `predict_event` / `DetectionResult` metadata in a future phase before running XGBoost on Suricata flows.

---

## 6. Security & Test Coverage — `PASS`

- Executed `.\venv\Scripts\python.exe -m pytest -v`: **`57 passed, 0 failed, 0 skipped` in `97.28s` (`0:01:37`)**.
- [test_suricata_hardening.py](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/tests/test_suricata_hardening.py) covers NDJSON isolation, shared `flow_id`, sensor/session isolation, reprocessing, UID spoofing, ground-truth stripping, RBAC (`403` viewer), oversized upload (`413`), and line-length limits.

---

## Recommended Fixes & Readiness Conclusion

1. **Ready for Research Telemetry Collection**: Yes — for collecting timestamped, sensor/session-isolated Suricata EVE `flow` and `alert` records into `network_events` for future temporal/session feature research.
2. **Recommended Small Fixes**:
   - Preserve original NDJSON `line_number` through `parse_suricata_upload_text` so `invalid_or_future_timestamp` reports the exact file line number.
   - Surface `imputed_feature_count` / `feature_coverage` in `predict_event` before using the 77-feature CICIDS2017 XGBoost model on 6-feature Suricata flows.
