# Phase 13C-1 – Wazuh Alert Ingestion Readiness Audit (Read-Only)

**Readiness Verdict:** **`FAIL` (Not Ready for Wazuh Alert Ingestion Until Phase 13C-2 Fixes Are Implemented)** — *`fetch_wazuh_alerts` currently queries Wazuh Manager `/agents` (agent inventory, not alerts), defaults `WAZUH_VERIFY_SSL=false`, has zero API callers or tests, and lacks safe canonical UID/ML-separation handling.*

---

## 1. Existing Integration Findings

Inspected [wazuh_service.py](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/services/wazuh_service.py), [monitoring_agent.py](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/agents/monitoring_agent.py#L248-L251), [config.py](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/config.py), [event_persistence.py](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/services/event_persistence.py), and `backend/tests/`:
- **No Active Callers or Tests**: `fetch_wazuh_alerts` and `NetworkMonitoringAgent.ingest_wazuh` have zero API routes, workflow callers, or unit tests.
- **Wrong Endpoint**: `fetch_wazuh_alerts` (`wazuh_service.py:51-74`) authenticates against Wazuh Manager API (`:55000`) and calls **`GET /agents`**, which returns **agent metadata**, not security alerts.
- **Insecure SSL Default**: `WAZUH_VERIFY_SSL` defaults to **`"false"`** (`wazuh_service.py:54`).
- **Fragile Normalizer**: `normalize_wazuh_alerts` (`wazuh_service.py:10-39`) uses `alert.get("id") or f"wazuh-{idx}"`, casts ports/rule levels without malformed-input guards, omits `agent.id`, `agent.name`, `rule.id`, `rule.description`, `rule.groups`, and does not set `label_provenance="ids_alert"`.

---

## 2. Recommended Wazuh Alert Source

- **Primary Pull Source — Wazuh Indexer (OpenSearch) REST API** (`POST {WAZUH_INDEXER_URL}/wazuh-alerts-*/_search`):
  - **Auth**: HTTP Basic / service-account credentials or client mTLS; **TLS verification enabled by default** (`WAZUH_VERIFY_SSL=true` + optional `WAZUH_CA_BUNDLE`).
  - **Pagination & Query Limits**: Bounded `size` (e.g., `1..500`), sorted by `[{"timestamp": "asc"}, {"_id": "asc"}]` with `search_after` cursor and explicit time-range filter.
  - **Timestamps**: ISO-8601 timezone-aware `timestamp` / `@timestamp` normalized to UTC (`timestamp_is_explicit=True` only when timezone-aware).
- **Complementary Offline/Push Source**: File-based Wazuh `alerts.json` / NDJSON alert array normalization (following the Phase 13B-2B Suricata isolation pattern) for offline testing and lab replay without live Wazuh connectivity.
- *Note*: Wazuh Manager API (`:55000`) should **not** be used for alert retrieval; `/agents` only provides host/agent inventory.

---

## 3. Proposed Wazuh Alert → `NetworkEvent` Mapping

| Wazuh Alert Field | `NetworkEvent` Target | Notes / Validation |
|---|---|---|
| `id` (or Indexer `_id`) | `raw_payload` + canonical `event_uid` input | Included in server-side SHA-256 UID alongside `sensor_id`, `capture_session_id`, `rule.id`, `agent.id`, `timestamp` |
| `rule.id`, `rule.description`, `rule.level`, `rule.groups` | `raw_payload` + `raw_features` (non-CICIDS metadata) | Never fabricated as CICIDS2017 flow features; `label_provenance = "ids_alert"` |
| `data.srcip` | `source_ip` | Validated IPv4/IPv6; if host-only alert lacks `data.srcip`, handle safely (e.g., `"0.0.0.0"` or isolate if network-required) |
| `data.dstip` / `agent.ip` | `destination_ip` | Validated IPv4/IPv6; host target is often `agent.ip` when `data.dstip` is absent |
| `data.srcport`, `data.dstport` | `source_port`, `destination_port` | Validated `0..65535` integer or `None` |
| `data.protocol` | `protocol` | Uppercase string or `None`/`"TCP"` |
| `agent.id`, `agent.name` | `raw_payload` + `sensor_id` (validated API param) | Host identity preserved in `raw_payload` |
| `timestamp` / `@timestamp` | `event_timestamp` | Timezone-aware UTC (`timestamp_is_explicit=True`); naive/missing → `timestamp_is_explicit=False` |
| Validated API `sensor_id`, `capture_session_id` | `sensor_id`, `capture_session_id` | Validated via `validate_optional_identifier` |
| *(None)* | `ground_truth_label` | **Always `NULL`** (`label_provenance="ids_alert"`) |

---

## 4. Security & Reliability Gaps

1. **TLS Verification**: Must default `verify_ssl=True` and support custom CA bundles (`WAZUH_CA_BUNDLE`); never log `WAZUH_API_PASSWORD` or tokens.
2. **RBAC & Sensor Authorization**: Ingestion endpoints/triggers for Wazuh alerts must enforce `require_ingestion_role` (`admin`, `analyst`, `sensor`; `403` `viewer`).
3. **Pagination, Rate & Timeouts**: Enforce bounded `limit`/`size`, explicit `timeout=10`, retry/backoff only on transient `5xx`/timeouts (never creating duplicate DB rows thanks to canonical `event_uid`), and malformed-alert isolation.
4. **UID Collision Prevention**: Update `compute_canonical_event_uid` in `event_persistence.py` to incorporate Wazuh `alert_id`, `rule_id`, and `agent_id` from `raw_payload` so distinct host alerts on the same IP/port do not collide.

---

## 5. ML Compatibility Assessment

- Wazuh alerts are **rule-based host/IDS alerts**, not 77-feature `CICFlowMeter` network flows.
- With only `Destination Port` populated (`1 / 77 = 1.30%` coverage, `76 / 77` median-imputed), `predict_event` flags `low_feature_coverage=True` (`1.30%`).
- **Policy**: Keep Wazuh rule-based alerts **strictly separate** from CICIDS2017 flow-based ML predictions (`label_provenance="ids_alert"`, `ground_truth_label=None`), and never convert `rule.level` into fabricated ML flow features or ground-truth labels.

---

## 6. Implementation Plan & Testing Strategy (Recommended Phase 13C-2 Scope)

1. **Canonical UID Extension**: Include Wazuh `wazuh_alert_id`, `rule_id`, `agent_id` in `compute_canonical_event_uid`.
2. **Harden `wazuh_service.py`**:
   - Default `WAZUH_VERIFY_SSL=true` (+ `WAZUH_CA_BUNDLE`).
   - Query Wazuh Indexer `POST /wazuh-alerts-*/_search` with bounded `size` and `search_after` pagination.
   - Harden `normalize_wazuh_alerts` / `parse_wazuh_alerts_text` with per-record malformed isolation (matching Suricata), safe IP/port/rule parsing, and `label_provenance="ids_alert"`.
3. **API & Persistence Integration**: Add safe Wazuh JSON/NDJSON upload or `/api/events/wazuh/ingest` (or extend `/upload`) behind `require_ingestion_role` + `persist_network_event`, without calling live Wazuh servers in tests.
4. **Testing Strategy (Mocked/Offline)**: Mocked Indexer `_search` responses, SSL `verify=True` enforcement, malformed/empty alert isolation, canonical UID uniqueness across `rule.id`/`agent.id`/`alert.id`, duplicate reprocessing, RBAC (`403` `viewer`), `ground_truth_label=None`, and ML low-coverage warning (`1/77 = 1.30%`).

**Recommendation**: Proceed to **Phase 13C-2 (Wazuh Alert Ingestion Hardening)** using mocked Indexer tests and offline alert-JSON normalization.
