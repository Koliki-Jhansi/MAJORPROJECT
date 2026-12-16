# Phase 13C-2 – Wazuh Alert Ingestion Hardening Report

**Final Verdict:** **`PASS` (Mocked Indexer & Offline Fixture Verification)** — *Note: Live Wazuh deployment connectivity has not been tested (mocked Indexer HTTP responses and offline fixtures only).*

---

## 1. Modified & Created Files

- **Modified**:
  - [wazuh_service.py](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/services/wazuh_service.py) — replaced `/agents` query with Wazuh Indexer `POST /{index}/_search`, enabled TLS verification by default (`WAZUH_VERIFY_SSL=true`, `WAZUH_CA_BUNDLE`), added bounded `search_after` pagination + duplicate-page loop guard, added connect/read timeouts, and added `parse_wazuh_upload_text` for offline JSON/NDJSON isolation.
  - [event_persistence.py](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/services/event_persistence.py) — extended `compute_canonical_event_uid` (scoped strictly to `source_type == "wazuh"`) with `wazuh_alert_id`, `wazuh_rule_id`, and `wazuh_agent_id`, preserving Suricata/CSV UIDs unchanged.
  - [monitoring_agent.py](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/agents/monitoring_agent.py) — propagated `sensor_id`/`capture_session_id` in `ingest_wazuh` and preserved `protocol=None` when absent on Wazuh alerts.
  - [events.py](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/api/events.py) — added `POST /api/events/wazuh/upload` and `POST /api/events/wazuh/fetch` behind `require_ingestion_role` and `persist_network_event`.
- **Created**:
  - [test_wazuh_hardening.py](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/tests/test_wazuh_hardening.py) — mocked Indexer & offline NDJSON test suite.

---

## 2. Implemented Endpoints, Auth & Pagination

- `POST /api/events/wazuh/upload` (`.json`/`.ndjson`, `max_rows: 1..5000`, `sensor_id`, `capture_session_id`, `require_ingestion_role`).
- `POST /api/events/wazuh/fetch` (`limit: 1..500`, `since_minutes: 1..1440`, `sensor_id`, `capture_session_id`, `require_ingestion_role`).
- **Indexer Auth & TLS**: HTTP Basic auth (`WAZUH_API_USER` / `WAZUH_API_PASSWORD`), `WAZUH_VERIFY_SSL=true` default, `WAZUH_CA_BUNDLE` support, `(connect, read)` timeouts, and credential-redacted `WazuhClientError`.
- **Pagination**: Deterministic sort `[{"timestamp": {"order": "asc"}}, {"_id": {"order": "asc"}}]` with `search_after` cursor and duplicate-cursor stop guard.

---

## 3. Alert Mapping, Canonical UID & ML Separation

- Maps `id`/`_id`, `rule.*`, `agent.*`, `data.srcip`, `data.dstip`/`agent.ip`, `data.srcport`/`dstport`, `data.protocol`, and `timestamp`/`@timestamp` into `NetworkEvent` + `raw_payload` without fabricating missing ports or protocol values.
- Sets `label_provenance="ids_alert"` and `ground_truth_label=None`.
- `raw_features` stores `{}` (or `{"Destination Port": dst_port}` when present); `predict_event` flags `1/77 (1.30%)` with `low_feature_coverage=True` and never treats `rule.level` as a flow feature.

---

## 4. Complete Backend Test Results & Limitations

- **`.\venv\Scripts\python.exe -m pytest -v`**: **`62 passed, 0 failed, 0 skipped`** in `131.40s` (`0:02:11`).
- **Limitations**: Tested strictly with mocked Indexer HTTP responses and offline JSON/NDJSON fixtures (live Wazuh server integration is unverified until connected in an authorized lab/SOC environment).
