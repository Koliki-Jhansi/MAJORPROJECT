# Phase 13D – Overall Cybersecurity Research Project Readiness Audit (Read-Only)

**Overall Verdict:** **`CONDITIONAL PASS`** — *The software architecture, RBAC/security controls, schema/provenance hardening, and closed-set CICIDS2017 ML + 6-agent workflow benchmarks are **ready for final research-paper preparation** (with honest scope boundaries). Live Wazuh/Suricata daemon telemetry collection, temporal/session feature evaluation, and effective unseen-attack/zero-day detection remain **incomplete** and must not be claimed.*

---

## 1. Six-Agent Architecture Verification — `PASS`

Inspected all six agents and [workflow.py](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/orchestrator/workflow.py):
1. **Network Monitoring (`NetworkMonitoringAgent`, `monitoring_agent.py`)**: Normalizes CSV, Suricata, Wazuh, and API events; enforces server-side canonical `event_uid`, UTC timestamp validation, `timestamp_is_explicit`, and `ground_truth_label` stripping via `event_persistence.py`.
2. **Threat Detection (`ThreatDetectionAgent`, `detection_agent.py`)**: Invokes `predict_event` (`ml/predict.py`), returning `predicted_label`, `is_malicious`, `confidence`, `class_probabilities`, `should_investigate`, and 7-field feature-coverage metadata (`total_feature_count`, `populated_feature_count`, `imputed_feature_count`, `feature_coverage_percentage`, `incomplete_feature_coverage`, `low_feature_coverage`, `feature_coverage_warning`).
3. **Threat Investigation (`ThreatInvestigationAgent`, `investigation_agent.py`)**: Queries historical `NetworkEvent` count by `source_ip`, maps `attack_category` to MITRE ATT&CK (`mitre_mapping.py`), generates narrative via `llm_service.py`, and explicitly lists `unavailable_data` (no fabricated threat-intel lookups).
4. **Risk Assessment (`RiskAssessmentAgent`, `risk_agent.py`)**: Transparent 0–100 formula (`confidence*40 + category_severity + min(15, repeated*3) + min(10, mitre*5)`); benign returns `0.0` (`Low`).
5. **Incident Response (`IncidentResponseAgent`, `response_agent.py`)**: Policy-checked (`evaluate_response_policy`), defaults to `response_simulation_mode=True` and `require_human_approval_for_high_risk=True`, simulated via `execute_simulated_response`.
6. **Reporting & Learning (`ReportingLearningAgent`, `reporting_agent.py`)**: Compiles explainable incident reports without modifying production ML weights.

- **Workflow Routing & Resilience**: Benign events short-circuit (`monitoring → detection → END`); malicious events traverse all 6 agents; downstream agent failures are caught, secret-sanitized (`sanitize_exception`), and persisted in `AgentExecutionLog`.

---

## 2. Telemetry Integration Status

| Component | Status | Evidence |
|---|---|---|
| **CICIDS2017 Dataset & CSV Upload** | **Completed & Tested** | `prepare_dataset.py` (`2,520,798` cleaned rows), `/api/events/upload` `.csv` (`timestamp_is_explicit=False`). |
| **Suricata EVE JSON/NDJSON Upload** | **Completed & Tested** | `suricata_service.py` + `/api/events/upload`: malformed-line isolation, exact NDJSON line numbers, `65,536`-byte limit, `flow`/`alert` UID separation (`6/77` low-coverage ML warning). |
| **Wazuh Indexer (`/_search`) & Offline NDJSON** | **Implemented & Mock-Tested** | `wazuh_service.py` + `/api/events/wazuh/upload` & `/fetch`: TLS `verify=True` default, `search_after` pagination, agent/rule UID isolation (`1/77` low-coverage warning). **Live Wazuh deployment NOT validated** (no Wazuh/Docker available in Phase 13C-3 / 13C-3.1). |
| **Live Daemon Monitoring (Suricata/Zeek/Wazuh)** | **Not Implemented** | File/pull endpoints only; no continuous daemon tailing or Zeek parser. |

---

## 3. Machine Learning & Experimental Evaluation

- **Frozen Production Baseline (`cicids2017_xgb_200k_clean`)**: `xgboost`, `200,000` stratified rows (`160k`/`40k`), `77` features, `15` classes → **`99.84%`** holdout accuracy, `0.896985` macro F1, `0.998361` weighted F1, `0.000752` FPR; 5-fold CV `0.998490 ± 0.000115` accuracy, `0.885958 ± 0.011670` macro F1.
- **Strict Unseen-Day Benign Generalization (Phase 10B/10C, Monday Excluded)**: `0.0231%` FPR (`114 / 494,407`) vs active `0.0053%` (`26 / 494,407`).
- **Unseen Attack-Family Generalization (Phase 11B/11C, Tuesday `FTP-Patator` & `SSH-Patator` Excluded)**: **`0.1446%`** combined recall (`20 / 13,835` all; `0.2185%` unique) — closed-set XGBoost defaults `>99.78%` of unseen attack flows to `BENIGN`.
- **Hybrid Anomaly Detection Baseline (Phase 12B, `BENIGN`-only `IsolationForest`)**: **`0.0%`** recall at `0.1%`–`1.0%` validation FPR (`ROC-AUC = 0.6900` all / `0.7457` unique) — heavy-tailed `BENIGN` outliers mask low-rate brute-force flows in single-flow space.
- **Temporal/Session Feature Gap (Phase 12C–12E)**: `MachineLearningCVE/*.csv` lacks `Source IP`, `Destination IP`, and `Timestamp`; live PostgreSQL `network_events` (`503` rows) are 1-day test/CSV-replay records with ingestion timestamps and `100%` null `source_port`.

---

## 4. Security, Database & Verified Test Results

- **Auth & RBAC**: JWT authentication, `require_ingestion_role` (`admin`, `analyst`, `sensor`; `403` `viewer` across `/ingest`, `/upload`, `/agents/run`, `/wazuh/*`), admin-only high-risk incident approval/rejection, secret sanitization (`sanitize_exception`), and caller-supplied `ground_truth_label` stripping.
- **Database (`cybersecurity_agentic_ai`)**: PostgreSQL 19.0; `network_events` has `503` preserved rows, Phase 13A migration `001` applied and idempotent (6 telemetry/provenance columns + 3 composite indexes).
- **Verified Backend Test Suite (Phase 13C-2.1)**: **`62 passed, 0 failed, 0 skipped`** in `126.75s` (`0:02:06`).

---

## 5. Research Contribution & Gap Analysis

### Defensible Contributions
1. End-to-end **6-agent LangGraph SOC architecture** with policy guardrails, human-in-the-loop approval, simulation safety, and explainable risk/MITRE reporting.
2. **Leakage-free CICIDS2017 ML benchmarking** (`99.84%` in-distribution, `0.0231%` strict unseen-day benign FPR) with exact training-row hash exclusion and reproducibility audits.
3. **Empirical demonstration of closed-set & single-flow anomaly limits** (`0.1446%` XGBoost and `0.0%` Isolation Forest recall on unseen `FTP-Patator`/`SSH-Patator`), plus feature-coverage transparency (`6/77` Suricata, `1/77` Wazuh).
4. **Hardened multi-source ingestion & provenance schema** separating explicit sensor timestamps, IDS alerts (`ids_alert`), ML predictions, and verified ground truth.

### Claims That Must NOT Be Made (Lack Evidence)
- Do **not** claim zero-day or unseen attack-family detection capability.
- Do **not** claim live Wazuh/Suricata/Zeek production deployment validation.
- Do **not** claim session-level/temporal detection effectiveness (untested due to missing identifiers in `MachineLearningCVE` and insufficient `NetworkEvent` telemetry).
- Note missing baseline comparisons: Random Forest vs XGBoost unseen-day/unseen-attack comparison was not run on Phase 10B/11B splits; `IsolationForest` was only tested on single-flow features.

---

## 6. Recommended Next Phases (Priority Order)

1. **Priority 1 – Research Paper Preparation (Supported Now)**: Consolidate Phases 8–13 verified metrics, architecture diagrams, and honest negative findings (Phase 11B/12B) into the thesis/paper.
2. **Priority 2 – Controlled Lab Telemetry Collection (Optional Future Work)**: Provision Suricata + Wazuh in a Docker/VM lab across `>= 7` days to populate real timestamped `network_events` (`timestamp_is_explicit=TRUE`) with verified attack-injection ground truth, then run Phase 13C-3 Stages A–C.
3. **Priority 3 – Causal Session/Temporal Feature Experiment (Optional Future Work)**: Compute `[t - W, t]` per-`(source_ip, destination_ip, destination_port)` features on multi-day `TrafficLabelling` CSVs or lab `NetworkEvent` telemetry to test unseen `FTP-Patator`/`SSH-Patator` detection.
