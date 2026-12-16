# Phase 12F – Real Network Telemetry Collection Architecture and Integration Feasibility

**Status:** Strictly Read-Only Architecture Audit (no tools installed, no datasets downloaded, no production code or database records modified).

---

## 1. Existing Architecture & Verified Integrations

Inspected [models.py](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/database/models.py) (`NetworkEvent`, `DetectionResult`), [monitoring_agent.py](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/agents/monitoring_agent.py), [events.py](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/api/events.py), [suricata_service.py](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/services/suricata_service.py), and [wazuh_service.py](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/services/wazuh_service.py).

- **Suricata EVE JSON**: Partially integrated for **manual file/JSON upload** (`POST /api/events/upload` → `parse_suricata_eve_records`). No live daemon/log-tailer exists. Populates only `7` `raw_features` keys (`71` CICIDS2017 features missing) and uses `flow_id` or `suricata-{idx}` for `event_uid`, which can collide across `flow`+`alert` events or separate uploads.
- **Wazuh**: Partially integrated via `normalize_wazuh_alerts` (`2` `raw_features` keys). `fetch_wazuh_alerts` currently queries `GET /agents` (agent metadata rather than alerts) and defaults `WAZUH_VERIFY_SSL=false`.
- **Zeek (`conn.log`)**: **Not integrated** anywhere in the codebase.

---

## 2. Telemetry Source Feasibility

Full field mapping is recorded in [phase12f_telemetry_field_mapping.json](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/documentation/research/phase12/phase12f_telemetry_field_mapping.json).

| Source | Core 5-Tuple & Timestamp | Packet / Byte Counts | Label / Signal Type | Integration Complexity |
|---|---|---|---|---|
| **Suricata EVE JSON** (`flow` + `alert`) | `timestamp`, `src_ip`, `dest_ip`, `src_port`, `dest_port`, `proto` | `flow.pkts_toserver/toclient`, `flow.bytes_toserver/toclient` | `alert.signature`, `alert.category`, `alert.severity` (**IDS alert**, not ground truth) | **Low–Medium**: Add live tailer/shipper + fix `event_uid` hash (`flow_id + event_type + timestamp`) |
| **Zeek (`conn.log` JSON)** | `ts`, `id.orig_h/p`, `id.resp_h/p`, `proto` | `orig_pkts`, `resp_pkts`, `orig_bytes`, `resp_bytes`, `duration` | `conn_state` (`S0`, `SF`, `REJ`, `RSTO`) — ideal for failed/short connection patterns; no attack label | **Medium**: New lightweight JSON-lines parser |
| **Wazuh Alerts** | `timestamp`, `data.srcip`, `data.dstip`, `data.srcport/dstport` | Unavailable in host/auth alerts | `rule.id`, `rule.groups` (captures SSH/FTP auth failures!); **IDS/host alert**, not ground truth | **Medium**: Fix `fetch_wazuh_alerts` endpoint + enforce TLS verification |

**Recommended Primary Architecture**: **Suricata EVE JSON (`flow` + `alert`)** (or **Zeek `conn.log`**) for complete network-flow 5-tuples, packet/byte counts, and explicit timestamps, paired with **Wazuh** host/auth alerts for SSH/FTP authentication-failure context.

---

## 3. `NetworkEvent` Database Schema Gaps

Current `NetworkEvent` preserves `event_timestamp`, `source_type`, `source_ip`, `destination_ip`, `source_port`, `destination_port`, `protocol`, `event_uid`, and `created_at`. To support leak-free temporal ML research, future schema additions are needed:
1. `ingested_at` (`DateTime(timezone=True)`) — distinct from original sensor `event_timestamp`.
2. `timestamp_is_explicit` (`Boolean`) — reject/exclude ingestion-fallback timestamps from temporal windows.
3. `sensor_id` (`String(64)`) & `capture_session_id` (`String(64)`) — isolate sensors and day/capture boundaries.
4. `ground_truth_label` (`String(64)`, nullable) & `label_provenance` (`String(32)`, nullable: `ground_truth` | `analyst_verified` | `ids_alert` | `ml_prediction`) — strictly separate verified ground truth from IDS alerts and ML predictions (`DetectionResult`).

---

## 4. Collection Protocol, Security & Reliability

### Collection & ML Separation Protocol
- Collect across **multiple independent capture days** (`>= 7` days) with explicit UTC sensor timestamps (`timestamp_is_explicit=True`) and `capture_session_id` boundary markers.
- **Label Separation**: Never treat `DetectionResult.predicted_label` or unverified IDS alerts as ground truth; use verified attack-injection logs or analyst-verified labels (`label_provenance in {"ground_truth", "analyst_verified"}`).
- **Temporal Splits**: Partition train/validation/test strictly by `capture_session_id` / day (never random flow splits), resetting causal backward windows `[t - W, t]` at day boundaries.
- **Privacy & Retention**: Anonymize/pseudonymize external/sensitive IPs consistently (e.g., keyed HMAC-SHA256 prefix-preserving or per-session salt) before long-term research export, and enforce bounded retention on `raw_payload`.

### Security Controls Needed Before Live Ingestion
- **Sensor Authentication**: Replace generic user JWT access on ingestion with dedicated `sensor` service credentials or mTLS + HMAC payload signing.
- **Anti-Spoofing & UID Integrity**: Always compute `event_uid` server-side from canonical sensor fields (do not trust client-supplied `event_uid` blindly); validate timestamp drift bounds against `ingested_at`.
- **Rate Limiting & Validation**: Enforce per-sensor rate limits and strict Pydantic bounds on `/api/events/ingest` and `/api/events/upload` to prevent ingestion flooding or window poisoning.
- **Audit Logging**: Log sensor ID, ingestion batch counts, rejected/malformed events, and duplicate skips.

---

## 5. Recommended Implementation Sequence (Future Phases)

1. **Schema Migration**: Add `timestamp_is_explicit`, `ingested_at`, `sensor_id`, `capture_session_id`, `ground_truth_label`, `label_provenance` to `NetworkEvent`.
2. **Hardening**: Add server-side `event_uid` enforcement, sensor auth/rate limiting, and fix `suricata_service.py` `flow_id` UID collisions and `wazuh_service.py` SSL/endpoint.
3. **Collector**: Deploy a controlled Suricata/Zeek + Wazuh forwarder in an isolated lab/SOC segment across multiple days, logging verified attack-injection windows for ground truth.
4. **Temporal Experiment**: Run causal `[t - W, t]` window feature extraction on verified multi-day `NetworkEvent` data with day-boundary resets and strict unseen-day evaluation.
