# Phase 12D – CICIDS2017 Temporal Dataset Availability and Alignment Audit

**Status:** Strictly Read-Only Audit (no datasets downloaded, no CSVs modified or merged, no models trained, no production/database changes).

---

## 1. Discovered Datasets & Workspace Inventory

Scanned `backend/dataset/` and the surrounding workspace (`C:\Users\kolik\OneDrive\Documents\Major`, excluding `venv`/`.venv`/`node_modules`/`.git`):

- **`MachineLearningCVE` CSVs (Present — 8 files)**:
  - `Monday-WorkingHours.pcap_ISCX.csv` (`176,927,918` bytes, `79` cols)
  - `Tuesday-WorkingHours.pcap_ISCX.csv` (`135,078,995` bytes, `79` cols)
  - `Wednesday-workingHours.pcap_ISCX.csv` (`225,166,395` bytes, `79` cols)
  - `Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv` (`52,023,263` bytes, `79` cols)
  - `Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv` (`83,102,436` bytes, `79` cols)
  - `Friday-WorkingHours-Morning.pcap_ISCX.csv` (`58,316,725` bytes, `79` cols)
  - `Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv` (`76,906,168` bytes, `79` cols)
  - `Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv` (`77,123,859` bytes, `79` cols)
- **Prepared Dataset & Metadata (Present — 2 files)**:
  - `backend/dataset/prepared/cicids2017_prepared.csv` (`882,710,244` bytes, `2,520,798` rows, `79` cols)
  - `backend/dataset/prepared/preparation_report.json` (`5,206` bytes)
- **`TrafficLabelling` CSVs**: **NOT PRESENT**
- **`PCAP` / `PCAPNG` Files**: **NOT PRESENT**

Full inventory is recorded in [phase12d_dataset_inventory.json](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/documentation/research/phase12/phase12d_dataset_inventory.json).

---

## 2. Required Field Availability

| Field | Status in Available CSVs | Data Type |
|---|---|---|
| `Flow ID` | **Missing** | — |
| `Source IP` | **Missing** | — |
| `Destination IP` | **Missing** | — |
| `Source Port` | **Missing** | — |
| `Destination Port` | Present | `int64` |
| `Protocol` | **Missing** | — |
| `Timestamp` | **Missing** | — |
| Packet count (`Total Fwd Packets`, `Total Backward Packets`) | Present | `int64` |
| Byte count (`Total Length of Fwd Packets`, `Total Length of Bwd Packets`) | Present | `int64` |
| `Label` | Present | `str` |

---

## 3. Alignment Feasibility Assessment

- **Current Status**: **Blocked / Not Possible** on disk because neither `TrafficLabelling` CSVs nor `PCAP`/`PCAPNG` files are present.
- **Why Merging Would Be Unsafe Even If Acquired**:
  - Row-number alignment is invalid across CICIDS2017 releases due to malformed/NaN row filtering and `307,078` exact feature duplicates (`preparation_report.json`).
  - Matching on the `78` shared numeric flow features creates **many-to-many** collisions whenever identical background flows (e.g., DNS/NTP/keepalive) occur at different timestamps or between different IPs.
  - **Recommendation**: If `TrafficLabelling` CSVs are obtained later, compute causal temporal features directly on `TrafficLabelling` (sorting by `Timestamp` within each day) and then drop identifier columns before modeling, rather than merging onto `MachineLearningCVE`.

---

## 4. Temporal Feature Feasibility: Offline vs. Live

- **Offline CICIDS2017 (`MachineLearningCVE` / `prepared`)**: **Not feasible** for IP-grouped connection counts, port diversity, flow frequency, cross-flow packet/byte windows, or cross-flow inter-arrival statistics due to missing `Source IP`, `Destination IP`, `Source Port`, `Protocol`, and `Timestamp`.
- **Live SOC (`NetworkEvent` in PostgreSQL)**: **Feasible** in principle because `NetworkEvent` stores `source_ip`, `destination_ip`, `source_port`, `destination_port`, `protocol`, and `event_timestamp`, enabling causal backward rolling-window aggregation (`[t - W, t]`) over live Suricata/Wazuh/API telemetry.

---

## 5. Leakage-Free Evaluation Design & Recommended Next Experiment

If `TrafficLabelling` CSVs are acquired in a future phase (or evaluated on a controlled live-telemetry replay):
1. **Split**: 7 non-Tuesday days for training & validation; Tuesday held out strictly for final evaluation.
2. **Causal Windows & Resets**: Sort by `Timestamp` within each capture day; reset all rolling-window state at day boundaries; compute backward-only windows `[t - W, t]` (`W ∈ {10s, 60s, 300s}`).
3. **Exclusions & Metrics**: Retain exact `X_train` feature-vector overlap exclusion, group/session-aware evaluation where IPs permit, and report both all-eligible and unique-eligible metrics against frozen Phase 11B (`0.1446%` recall) and Phase 12B (`0.0%` recall).
4. **Remaining Risks**: Capture-day confounding on Tuesday (day drift vs. attack novelty) and session-level correlation across flows from the same burst.

**Recommended Next Step**: Keep the current single-flow ML pipeline scoped to known-signature detection (as validated in Phases 8–11), and either (a) acquire the official CICIDS2017 `TrafficLabelling` CSVs if offline temporal experimentation on `FTP-Patator`/`SSH-Patator` is required, or (b) implement **behavioral/temporal rule or sliding-window correlation** in the live `NetworkMonitoringAgent` / `ThreatDetectionAgent` layer over `NetworkEvent` (with a controlled synthetic/replay evaluation).
