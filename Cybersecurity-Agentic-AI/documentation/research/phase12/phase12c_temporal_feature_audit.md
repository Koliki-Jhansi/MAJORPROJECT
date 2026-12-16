# Phase 12C – Session-Level and Temporal Feature Feasibility Audit

**Status:** Strictly Read-Only Feasibility Audit (no datasets generated, no models trained, no production code or PostgreSQL records modified).

---

## 1. Research Motivation

Phase 11B (`0.1446%` unseen-attack recall) and Phase 12B (`0.0%` unseen-attack recall at `0.1%`–`1.0%` validation FPR) showed that single-flow features alone fail to separate unseen `FTP-Patator` and `SSH-Patator` brute-force attacks from normal `BENIGN` traffic. Empirical inspection of `Tuesday-WorkingHours.pcap_ISCX.csv` confirms why:
- `FTP-Patator` (`7,938` flows): `7,937` on port `21`, median duration `4.04 s`, median `6` fwd / `6` bwd packets, `0` RST flags.
- `SSH-Patator` (`5,897` flows): `5,897` on port `22`, median duration `2.48 s`, median `14` fwd / `12` bwd packets, `0` RST flags.
- `BENIGN` (`432,074` flows): includes `2,136` normal port-22 SSH flows. Individually, a single Patator login attempt resembles a normal interactive FTP/SSH session; its distinguishing signature is **high-frequency repetition** from an attacker IP to a target `(destination_ip, destination_port)` within a short time window.

---

## 2. Critical Finding: Source CSV Schema vs. Live Architecture

1. **Current `MachineLearningCVE/*.csv` Datasets Lack Session Identifiers**:
   - All 8 CSVs in `backend/dataset/MachineLearningCVE/` contain exactly **`79` columns**: `77` numeric flow features (`Destination Port` .. `Idle Min`), `1` redundant column (`Fwd Header Length.1`), and `Label`.
   - They contain **no `Flow ID`, no `Source IP`, no `Destination IP`, no `Source Port`, no `Timestamp`, and no `Protocol`**.
   - Additionally, [preprocessing.py](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/ml/preprocessing.py#L15-L32) explicitly strips identifier columns (`NON_FEATURE_COLUMNS`) even when present in other datasets.
2. **Live System Architecture Already Captures Session Identifiers**:
   - [models.py](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/database/models.py#L48-L66) (`NetworkEvent`) and [monitoring_agent.py](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/agents/monitoring_agent.py#L73-L90) normalize and store `source_ip`, `destination_ip`, `source_port`, `destination_port`, `protocol`, `event_timestamp`, and deterministic `event_uid` (excluding ingestion timestamp when CSVs lack timestamps).
   - **Implication**: True IP-grouped temporal features **cannot** be computed from the current `MachineLearningCVE` CSVs, but **can** be computed in the live SOC pipeline (Suricata EVE / Wazuh / API telemetry) or offline if the CICIDS2017 **TrafficLabelling** CSVs (which include `Flow ID`, `Source IP`, `Destination IP`, `Source Port`, `Timestamp`) or raw PCAPs are acquired.

---

## 3. Candidate Temporal & Session Feature Assessment

Full structured comparison is in [phase12c_feature_feasibility.json](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/documentation/research/phase12/phase12c_feature_feasibility.json).

| Candidate Feature | Available in `MachineLearningCVE` CSVs? | Requires TrafficLabelling CSV / PCAP / Live Telemetry? | Online Computable? |
|---|---|---|---|
| Flow counts per `(source_ip, destination_ip)` | **No** (no IPs) | **Yes** | Yes (causal window) |
| Connection attempts within fixed time windows | **No** (no IPs/timestamps) | **Yes** | Yes |
| Fwd/bwd packet count aggregates (per window) | **Partial** (within-flow only) | **Yes** (for cross-flow window) | Yes |
| Total bytes per time window | **No** (no IPs/timestamps) | **Yes** | Yes |
| Avg & max flow duration (per window) | **Partial** (within-flow only) | **Yes** (for cross-flow window) | Yes |
| Inter-arrival time stats (cross-flow) | **Partial** (within-flow packet IAT only) | **Yes** (for cross-flow IAT) | Yes |
| Repeated attempts to same `(dst_ip, dst_port)` | **No** | **Yes** | Yes |
| Source-to-destination connection frequency | **No** | **Yes** | Yes |
| TCP flag frequency & combinations | **Partial** (within-flow flags/ratios) | Only for per-IP window rates | Yes |
| Destination port diversity per `source_ip` | **No** | **Yes** | Yes |
| Failed / short connection patterns | **Partial** (transport-level RST/short only; Patator had `0` RST) | **Yes** (PCAP/Wazuh/Suricata for auth failure) | Yes |

---

## 4. Temporal Grouping & Leakage-Free Evaluation Design

- **Why CSV Row-Order Grouping Is Invalid**: Without `Timestamp` and `Source IP`, grouping `MachineLearningCVE` rows by CSV index or `Destination Port` alone mixes unrelated users, cannot separate concurrent benign SSH/HTTP clients, and is invalidated by internal deduplication (`19,382` `BENIGN`, `2,005` `FTP-Patator`, `2,678` `SSH-Patator` duplicates on Tuesday).
- **Session-Split Leakage Risk**: Randomly splitting individual flows (`train_test_split` on single flows) places flows from the **same brute-force burst/session** into both training and test sets, inflating temporal-feature accuracy. Splits **must** group by capture day (e.g., 7 non-Tuesday days for train/val; Tuesday held out) or by non-overlapping session time blocks.
- **Strict Causal Window Protocol (For Future Phase 12D/13 if TrafficLabelling CSVs / Live Telemetry Are Used)**:
  1. Sort events strictly by `event_timestamp` within each capture day (never cross day boundaries or train/eval boundaries).
  2. Compute rolling aggregates using **strictly causal backward windows `[t - W, t]`** (e.g., `W ∈ {10s, 60s, 300s}`) so **zero future flows** influence an earlier flow.
  3. Fit scalers/imputers and calibrate thresholds **only** on the 7 non-Tuesday days.
  4. Retain exact `X_train` overlap exclusion on Tuesday and report both all-eligible and unique-eligible metrics alongside frozen Phase 11B and Phase 12B baselines.

---

## 5. Answers to Research Questions

1. **Can temporal aggregation expose repeated brute-force behavior hidden in individual-flow features?**
   *Hypothesized yes, pending experimental validation*: because `FTP-Patator` (`7,937` port-21 flows) and `SSH-Patator` (`5,897` port-22 flows) consist of repeated single-port connections from an attacker IP, causal per-`(source_ip, destination_ip, destination_port)` rate/count features directly target the burst pattern invisible to single-flow models. *(Not claimed as proven until experimentally validated.)*
2. **Which features are feasible using the existing `MachineLearningCVE` CSVs?**
   Only **within-flow** features (e.g., TCP flag ratios, packet/byte ratios, within-flow IAT); **no** IP-grouped or wall-clock time-window features are feasible from `MachineLearningCVE` CSVs.
3. **Which features require PCAP, TrafficLabelling CSVs, or live telemetry?**
   All IP-grouped, port-diversity, and time-windowed features require `Source IP`, `Destination IP`, and `Timestamp` (available in CICIDS2017 TrafficLabelling CSVs, raw PCAPs, or live `NetworkEvent` telemetry); application-layer auth failure codes require PCAP or host/IDS logs (Wazuh/Suricata).
4. **How can temporal features be calculated without future-data leakage?**
   By maintaining per-key causal sliding-window buffers `[t - W, t]` sorted by timestamp, resetting state across day/split boundaries, and never using centered or forward-looking windows.
5. **What is the fairest comparison against frozen Phase 11B and Phase 12B results?**
   Evaluate on the **same Tuesday day-excluded protocol** (7 non-Tuesday days for training/validation, Tuesday held out, exact training-row overlap exclusion, all-eligible and unique-eligible reporting) using TrafficLabelling CSVs aligned to the `77`-feature schema + causal temporal features vs. the `77`-feature-only baseline.
