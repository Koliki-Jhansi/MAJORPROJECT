# Performance and Scalability Assessment Report

**Project:** Agentic AI Cybersecurity Monitoring and Incident Response System  
**Scope:** Non-destructive local performance, latency, throughput, resource, and scalability assessment across API, CSV ingestion, 77-feature XGBoost inference, 6-agent LangGraph workflow, PostgreSQL 19, and React/Vite frontend.  
**Preservation:** Frozen ML model `active_model.joblib` (`cicids2017_xgb_200k_clean`, version `20261203T162339Z`, 77 features, 15 classes) and all PostgreSQL 19 historical records were preserved unmodified. Write benchmarks (CSV upload, batch evaluation, 6-agent persistence, login hashing) ran against isolated in-memory SQLite.

---

## 1. Test Environment & Dataset Baseline

| Metric | Observed Value |
|---|---|
| Operating System | `Windows-11-10.0.26300-SP0` |
| Python Runtime | `3.14.7` (`backend/venv/Scripts/python.exe`) |
| CPU | `Intel64 Family 6 Model 140 Stepping 1, GenuineIntel` (`8` logical CPUs) |
| System RAM | `7,975.3 MB` total (`1,728.4 MB` free / `78%` load at start; `985.6 MB` free / `87%` load at end) |
| PostgreSQL Server | PostgreSQL `19.0` (`9` active `pg_stat_activity` connections observed during follow-up) |
| Live PG19 Row Counts | `1,480` `network_events`, `201` `incidents`, `202` `response_actions`, `3,788` `agent_execution_logs` |

> **Scope Note:** All API and concurrency timings were measured locally via FastAPI `TestClient` (in-process ASGI, excluding external TCP/TLS network latency). Local single-host measurements do not establish multi-node production capacity.

---

## 2. API Performance (Read-Only vs. Live PostgreSQL 19, 10 Repetitions Each)

| Endpoint | HTTP Status | Avg (ms) | p95 (ms) | Max (ms) | Payload (KB) | Assessment |
|---|---|---|---|---|---|---|
| `GET /health` | `200` | `26.54` | `179.96` | `179.96` | `0.51` | PASS (cold DB ping spike on 1st call) |
| `GET /api/auth/me` | `200` | `15.99` | `24.89` | `24.89` | `0.16` | PASS |
| `GET /api/dashboard/stats` | `200` | `101.69` | `165.02` | `165.02` | `3.73` | PASS (multi-aggregate query) |
| `GET /api/events?limit=25&offset=0` | `200` | `36.91` | `58.59` | `58.59` | `14.63` | PASS |
| `GET /api/events/summary` | `200` | `43.66` | `64.50` | `64.50` | `0.17` | PASS |
| `GET /api/events/1487` | `200` | `25.32` | `31.72` | `31.72` | `2.64` | PASS |
| `GET /api/ml/threats?limit=25&offset=0` | `200` | `172.22` | `268.17` | `268.17` | `10.69` | WARN (moderately slow; `subquery` + joins) |
| `GET /api/ml/threats/1487` | `200` | `38.76` | `168.81` | `168.81` | `5.43` | PASS |
| `GET /api/incidents?limit=25&offset=0` | `200` | `118.66` | `184.71` | `184.71` | `9.20` | PASS |
| `GET /api/incidents/205` | `200` | `28.81` | `63.78` | `63.78` | `28.08` | PASS |
| `GET /api/reports?limit=25&offset=0` | `200` | `21.94` | `39.44` | `39.44` | `12.84` | PASS |
| `GET /api/agents/events?limit=25&offset=0` | `200` | `478.01` | `631.81` | `631.81` | `6.59` | **BOTTLENECK** |
| `GET /api/agents/events?limit=2000&offset=0` | `200` | `377.20` | `541.87` | `541.87` | `379.17` | **BOTTLENECK** (379 KB payload) |
| `GET /api/agents/events/1487/execution` | `200` | `25.74` | `39.66` | `39.66` | `4.18` | PASS |

- **Authentication (`POST /api/auth/login`, isolated SQLite, 5 runs):** `200 OK`, avg `543.75 ms`, max `627.45 ms` (expected CPU cost of `bcrypt` password verification).

---

## 3. CSV Processing & Upload Limits (Isolated SQLite)

| Batch Size | CSV Size (KB) | Upload Status | Upload Time (ms) | Evaluate Status | Evaluated Rows | Evaluate Time (ms) | Total Time (ms) |
|---|---|---|---|---|---|---|---|
| `10` rows | `3.25` | `201` | `95.25` | `200` | `10` | `378.74` | `473.99` |
| `100` rows | `20.74` | `201` | `133.36` | `200` | `90` *(10 deduped)* | `2,611.08` | `2,744.44` |
| `500` rows | `98.65` | `201` | `969.49` | `200` | `400` *(100 deduped)* | `11,545.37` | `12,514.86` |

- **Per-row evaluation cost:** `~28.9 ms/row` (`11,545.37 ms / 400 rows`) during `/api/events/evaluate-unevaluated` (single-row `predict_event` + DB persistence per row).
- **Process CPU & RSS Memory (`500`-row standalone run, `500/500` evaluated):**
  - Process RSS before ML load: `236.09 MB` (`Peak RSS: 236.09 MB`)
  - After `active_model.joblib` load: `254.93 MB` (`Peak RSS: 261.33 MB`)
  - After 500-row upload + evaluation: `Peak RSS: 267.23 MB` (`+5.90 MB` peak over model load)
  - CPU time (`time.process_time()`): `34.922 s` CPU vs `34.664 s` wall time (CPU-bound on 1 core).
- **Oversized upload rejection:** Configured limit is `200 MB` (`settings.max_upload_size_mb`). Uploading a `201 MB` file returned `HTTP 413 Content Too Large` in `2,232.66 ms` (`POST /api/events/upload` reads `await file.read()` into memory before checking `len(raw_bytes) > max_bytes`).

---

## 4. ML Inference Performance (`active_model.joblib`)

| Metric | Measured Value |
|---|---|
| Feature / Class Schema | `77` features, `15` classes |
| Cold Bundle Load (`load_trained_bundle()`) | `212.71 ms` |
| First Prediction (cold pipeline warmup) | `76.54 ms` |
| Warm Single Prediction (100 runs) | Avg `8.94 ms`, p95 `15.54 ms`, Max `19.06 ms` |
| Sequential Batch (500 single-event calls) | `4,724.98 ms` (`105.8 events/sec`) |
| Determinism (100 repeated runs) | `true` (100% identical label `BENIGN` and confidence) |

---

## 5. Six-Agent LangGraph Workflow Performance (Isolated SQLite)

| Scenario | Total Time (ms) | Monitoring (ms) | Detection (ms) | Investigation (ms) | Risk (ms) | Response (ms) | Reporting (ms) |
|---|---|---|---|---|---|---|---|
| **BENIGN** (short-circuit) | `46.87` | `0.259` | `21.712` | *(skipped)* | *(skipped)* | *(skipped)* | *(skipped)* |
| **Malicious (`PortScan`)** | `234.03` | `0.441` | `126.095` | `11.373` | `0.155` | `0.237` | `0.065` |

- **Duplicate Processing Check:** Re-running `execute_workflow_for_existing_event` on the already-processed malicious event returned the existing `incident_id = 1` (`incidents_before_rerun = 1`, `incidents_after_rerun = 1`), confirming duplicate incidents are not created.

---

## 6. Database & Connection Pool Analysis

- **Connection Pool (`backend/database/connection.py`):** SQLAlchemy `QueuePool` with `pool_size=5`, `max_overflow=10` (up to `15` concurrent connections per worker process), `pool_pre_ping=True`.
- **Indexes (`backend/database/models.py`):** Primary keys, `event_uid`, `source_ip`, `destination_ip`, `status`, `is_malicious`, `predicted_label`, `incident_uid`, `attack_category`, `severity`, `workflow_run_id`, `agent_name`, plus composite indexes (`ix_network_events_capture_session_ts`, `ix_network_events_src_ip_ts`, `ix_network_events_dst_ip_port_ts`) are present.
- **Query Bottleneck (`backend/api/agents.py`, `list_processed_events_for_agents`):** Executes `.all()` without SQL `LIMIT`/`OFFSET` (plus `NetworkEvent.agent_logs.any()` correlated `EXISTS`), loads all `1,480` rows into Python, issues `IN` queries over all `1,480` `det_ids` and `evt_ids`, and slices `[offset : offset + limit]` in Python afterward. This explains why `GET /api/agents/events?limit=25` averages `478.01 ms` (slower than `limit=2000` at `377.20 ms` because both load the entire table).

---

## 7. Frontend Build & Data-Fetching Assessment

- **Production Build (`vite build`):** `2,088` modules transformed in `11.32s`:
  - `dist/index.html`: `0.41 kB` (`0.28 kB` gzip)
  - `dist/assets/index-BK_5gGnk.css`: `13.97 kB` (`3.40 kB` gzip)
  - `dist/assets/index-CG2OZPnr.js`: `812.74 kB` (`231.91 kB` gzip) — triggers Vite's `> 500 kB` chunk-size warning (no route-level lazy loading / code splitting).
- **Oversized Frontend Fetch (`frontend/src/pages/IncidentsResponsePage.jsx` line 60):** Calls `fetchProcessedAgentEvents({ limit: 2000, offset: 0 })` on page load, pulling a `379.17 KB` JSON payload for all `1,480` events at once instead of server-side pagination/filtering.

---

## 8. Controlled Concurrency (Read-Only vs. PG19)

| Concurrency Level | Total Requests | Errors | Wall Time (s) | Throughput (req/s) | Avg Latency (ms) | Max Latency (ms) |
|---|---|---|---|---|---|---|
| `4` workers (5 req each) | `20` | `0` | `2.538` | `7.88` | `454.85` | `1,026.45` |
| `8` workers (5 req each) | `40` | `0` | `5.167` | `7.74` | `901.91` | `2,325.23` |

- **Observation:** Zero errors (`0/60`), but throughput plateaus at `~7.8 req/s` and max latency doubles (`1,026.45 ms` → `2,325.23 ms`) from 4 to 8 workers, largely driven by `/api/agents/events` full-table scans in the mixed workload.

---

## 9. Regression Verification

- **Backend Full Suite (`pytest -q`):** **`129 passed, 2 failed`** in `212.53s` (`0:03:32`).
  - Targeted suites (`test_batch_monitoring_workflow.py`, `test_threat_detection_api.py`, `test_agent_event_execution_api.py`, `test_security_audit_checks.py`): `8 passed, 0 failed, 0 skipped` in `18.12s`.
  - **Two pre-existing test failures observed:**
    1. `tests/test_investigation_and_risk_refinement.py::test_risk_agent_does_not_award_points_for_suggested_mitre_and_handles_invalid_inputs` (`AssertionError: assert 0.0 == 16.0` on `frequency_component`).
    2. `tests/test_phase5_e2e_workflow_validation.py::test_phase5_malicious_severity_matrix_agent_coordination_and_persistence` (`AssertionError: assert 2 >= 3` on `crit_inc.investigation.repeated_pattern_count`).
- **Frontend (`node --test src/utils/manualTextAnalyzer.test.mjs`):** `26 passed, 0 failed, 0 skipped` in `328.07 ms`.
- **Frontend Build (`npm run build`):** Succeeded in `11.32s` (`dist/assets/index-CG2OZPnr.js` `812.74 kB`).

---

## 10. Key Bottlenecks & Prioritized Recommendations

1. **Push pagination and filtering into SQL in `GET /api/agents/events` (`backend/api/agents.py`):** Apply `classification` / `search` filters, `COUNT(*)`, and `.offset(offset).limit(limit)` in SQL before loading `RiskAssessment` / `Incident` rows for just the current page (expected to reduce `limit=25` latency from `~478 ms` toward `< 50 ms`).
2. **Replace `limit: 2000` fetch in `IncidentsResponsePage.jsx`:** Use paginated/searchable API queries (or a lightweight event-summary dropdown endpoint) rather than loading `379 KB` / `1,480+` rows on mount.
3. **Vectorize batch ML inference (`backend/ml/predict.py` / `evaluate-unevaluated`):** Calling `imputer.transform` + `scaler.transform` + `model.predict_proba` on a 2D DataFrame batch instead of 1-row-at-a-time loops would substantially cut the `~28.9 ms/row` (`11.55 s` for 400 rows) batch evaluation time.
4. **Stream-check upload size before buffering (`backend/api/events.py`):** Check `Content-Length` or read in chunks up to `max_upload_size_mb` (`200 MB`) instead of calling `await file.read()` on the entire payload first.
5. **Enable route-level code splitting in Vite (`frontend/`):** Use `React.lazy` / `Suspense` or `build.rollupOptions.output.manualChunks` to bring the `812.74 kB` JS bundle below Vite's `500 kB` threshold.
