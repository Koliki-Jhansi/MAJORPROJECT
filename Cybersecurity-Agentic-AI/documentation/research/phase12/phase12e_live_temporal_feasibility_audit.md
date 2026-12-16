# Phase 12E – Live `NetworkEvent` Temporal Data Feasibility Audit

**Status:** Strictly Read-Only Audit (no production code modified, no PostgreSQL writes, no models trained, no raw IPs exposed).

---

## 1. Inspected Implementation & Field Provenance

- **ORM & Indexes** ([models.py](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/database/models.py#L48-L78)): `network_events` stores `event_uid` (unique index), `source_type`, `source_ip` (indexed), `destination_ip` (indexed), `source_port`, `destination_port`, `protocol`, `event_timestamp` (`DateTime(timezone=True)`), `raw_features` (`JSON`), `raw_payload` (`JSON`), `status` (indexed), and `created_at`.
- **Normalization & Deduplication** ([monitoring_agent.py](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/agents/monitoring_agent.py#L39-L196)):
  - Defaults missing `source_ip` / `destination_ip` to `"0.0.0.0"` and missing `protocol` to `"TCP"`.
  - `_parse_timestamp_with_origin` defaults missing timestamps to `datetime.now(timezone.utc)` (`has_explicit_ts=False`).
  - `_compute_event_uid` computes a 32-char SHA-256 fingerprint excluding `event_timestamp` when `has_explicit_ts=False`.
- **Ingestion API & Tests** ([events.py](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/api/events.py#L1-L90), `backend/tests/test_batch_processing.py`, `test_phase2_backend.py`): Deduplicates by `event_uid` before inserting into `network_events`.

---

## 2. PostgreSQL `NetworkEvent` Aggregate Audit (Read-Only)

Full aggregate inventory is recorded in [phase12e_live_temporal_inventory.json](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/documentation/research/phase12/phase12e_live_temporal_inventory.json).

- **Total `NetworkEvent` Rows**: **`503`**
- **Time Span & Days**: `2026-12-04 12:04:53.68+05:30` to `2026-12-04 19:40:52.38+05:30` (**`1` distinct UTC day**; `3` hourly ingestion bursts: `201`, `200`, `102`; `1`–`200` events/min, avg `125.75`/min).
- **Null Counts**: `source_ip`: `0`, `destination_ip`: `0`, **`source_port`: `503` (100% null)**, `destination_port`: `0`, `protocol`: `0`, `event_timestamp`: `0`.
- **Cardinality**: `52` distinct `source_ip`, `2` distinct `destination_ip`, `0` distinct `source_port`, `75` distinct `destination_port`, `503` distinct `event_uid`.
- **Distributions**:
  - `source_type`: `csv`: `401`, `api`: `102`
  - `protocol`: `TCP`: `503`
  - `status`: `ingested`: `451`, `processed`: `52`
- **Duplicates**: `0` duplicate `event_uid` groups; `0` duplicate `(source_ip, destination_ip, source_port, destination_port, protocol, event_timestamp)` groups.
- **Timestamp Origin Evidence**: `abs(created_at - event_timestamp)` has `min = 0.0012 s`, **`median = 0.2062 s`**, `max = 2.1643 s` — confirming `event_timestamp` reflects **ingestion time**, not true network occurrence time.
- **Labels & Features**: All `503` rows contain `78` `raw_features` keys (including packet/byte features). Only `52` rows have `DetectionResult` entries (`BENIGN`: `38`, `DDoS`: `9`, `SSH-Patator`: `3`, `Web Attack - Brute Force`: `2`), which are **model predictions**, not ground-truth labels.

---

## 3. Temporal Feature Feasibility (`1m`, `5m`, `15m`, `60m` Windows)

- **Schema Capability (Online Architecture)**: Directly available fields (`source_ip`, `destination_ip`, `destination_port`, `protocol`, `event_timestamp`, `raw_features`) **can** support causal backward windows (`[t - W, t]`) for connection attempts per `source_ip`, distinct `destination_port` / `destination_ip` per `source_ip`, packet/byte aggregates, and communication frequency **if** real timestamped telemetry (e.g., Suricata EVE / Wazuh) is ingested.
- **Current Stored Data Capability**: **Not meaningful** on the existing `503` rows because:
  1. `401` rows are `csv` uploads whose `event_timestamp` is the batch ingestion instant (`~200` rows/minute at ingestion speed, not real inter-arrival timing).
  2. `source_port` is `100%` null and `destination_ip` has only `2` distinct values.
  3. Only `1` day of test/demo data exists with `0` ground-truth labels.

---

## 4. Leakage & Evaluation Risks

1. **Ingestion-Time Distortion**: Using ingestion timestamps for `1m`–`60m` windows measures API upload speed rather than attacker burst rate.
2. **Insufficient Chronological Coverage**: `503` rows on `1` day cannot support train/validation/test chronological or day-boundary splitting.
3. **No Ground-Truth Labels**: Training or evaluating on `DetectionResult` predictions would train on the existing model's own biases (circular label leakage).
4. **Demo/Test Traffic**: The `503` rows are test/CSV-replay records, not representative production traffic.

---

## 5. Final Decision

**Decision: C — Current `NetworkEvent` data is insufficient.** *(Contingent path **B**: a live temporal experiment would become feasible only after collecting multi-day, explicitly timestamped Suricata/Wazuh/live-flow telemetry with verified ground-truth labels and real source/destination IPs and ports.)*
