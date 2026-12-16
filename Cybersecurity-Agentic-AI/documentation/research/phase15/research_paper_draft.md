# Agentic AI-Based Autonomous Cybersecurity Monitoring and Incident Response System

> **STATUS: FIRST DRAFT (Not Submission-Ready)**  
> Every metric in this draft is traced strictly to verified Phase 8–14 project artifacts. Unverified literature citations are marked `[TODO-REF-*]` in `reference_verification.md`.

---

## 1. Abstract

Modern Security Operations Centers (SOCs) face high alert volumes, fragmented telemetry across network and host sensors, and brittle closed-set machine learning (ML) classifiers that lack explainability and safe response controls. This paper presents an Agentic AI-Based Autonomous Cybersecurity Monitoring and Incident Response System built on a six-agent LangGraph state-graph architecture (`NetworkMonitoringAgent`, `ThreatDetectionAgent`, `ThreatInvestigationAgent`, `RiskAssessmentAgent`, `IncidentResponseAgent`, and `ReportingLearningAgent`) backed by PostgreSQL persistence, role-based access control (RBAC), human-in-the-loop approval for high-risk actions, and simulation-mode safeguards. We evaluate the detection subsystem on the CICIDS2017 benchmark using leak-free preprocessing, exact training-row hash exclusion, and strict day-held-out protocols. While a 15-class XGBoost classifier (`cicids2017_xgb_200k_clean`) achieves `99.84%` in-distribution holdout accuracy (`40,000` samples) and a Monday-excluded 7-day XGBoost model maintains a `0.0231%` strict unseen-day benign false-positive rate (`114 / 494,407` rows), excluding Tuesday (`FTP-Patator` and `SSH-Patator`) reveals that closed-set XGBoost detects only `0.1446%` (`20 / 13,835`) of unseen attack-family flows, and a `BENIGN`-only Isolation Forest sidecar achieves `0.0%` recall at `0.1%`–`1.0%` validation false-positive-rate thresholds (`ROC-AUC = 0.6900`). We further harden Suricata EVE JSON/NDJSON and Wazuh Indexer (`/_search`) ingestion with server-side canonical `event_uid` generation, explicit UTC timestamp provenance, ground-truth label protection, and ML feature-coverage warnings (`62/62` backend tests passing). Live Wazuh/Suricata daemon validation and temporal session-level experiments remain future work.

---

## 2. Introduction

Conventional intrusion detection relies either on signature-based Intrusion Detection Systems (IDS) such as Suricata and Wazuh—which generate high alert volumes requiring manual triage—or on supervised ML classifiers trained on static flow benchmarks. Standalone ML classifiers suffer from three operational gaps: (1) they output raw class labels without investigative context, MITRE ATT&CK mapping, or policy-constrained response; (2) they can silently produce high-confidence predictions even when live telemetry populates only a small fraction of expected flow features; and (3) high in-distribution accuracy on mixed-day splits can mask severe degradation under unseen attack families.

To address these gaps, our objectives are to:
1. Design and implement a six-agent LangGraph SOC workflow with benign short-circuiting, explainable risk scoring, RBAC, human approval, and simulation-mode response guardrails.
2. Conduct leakage-free ML evaluations on CICIDS2017 separating in-distribution performance, strict unseen-day benign false-positive generalization, and unseen attack-family detection (including a `BENIGN`-only Isolation Forest baseline).
3. Harden database persistence (`network_events`), Suricata EVE JSON/NDJSON ingestion, and Wazuh Indexer/offline alert ingestion with explicit timestamp, provenance, and feature-coverage contracts.

---

## 3. Related Work

Benchmark evaluation of modern network intrusion detection relies heavily on CICIDS2017, introduced by Sharafaldin et al. `[Sharafaldin2018]` using `CICFlowMeter` across five capture days. Gradient-boosted decision trees, particularly XGBoost `[Chen2016]`, are widely used for tabular NIDS classification due to sparsity-aware split finding and regularized tree boosting. For unsupervised anomaly detection, Liu et al. `[Liu2008]` introduced Isolation Forest, which isolates rare anomalies in linear time via random recursive partitioning without distance-metric overhead.

However, three gaps motivate this work `[TODO-REF-AGENTIC-SOC]`, `[TODO-REF-CICIDS-LEAKAGE]`, `[TODO-REF-TEMPORAL-NIDS]`:
- Studies evaluating CICIDS2017 with random flow-level splits risk duplicate and same-session leakage and rarely isolate entire capture days or unseen attack families.
- Few multi-agent SOC prototypes enforce strict provenance separation between explicit sensor timestamps, IDS alerts, ML predictions, and verified ground truth.
- Single-flow ML pipelines rarely surface incomplete-feature coverage when applied to sparse live IDS payloads.

---

## 4. Proposed Architecture

The system orchestrates six specialized agents inside a LangGraph `StateGraph` (`backend/orchestrator/workflow.py`):
1. **Network Monitoring Agent (`NetworkMonitoringAgent`)**: Validates and normalizes CSV, Suricata, Wazuh, and API payloads via `event_persistence.py`, enforcing server-side canonical SHA-256 `event_uid`, UTC timestamp normalization (`timestamp_is_explicit`), `sensor_id`/`capture_session_id` validation, and caller-supplied `ground_truth_label` stripping.
2. **Threat Detection Agent (`ThreatDetectionAgent`)**: Runs `predict_event` (`backend/ml/predict.py`) and emits class probabilities plus feature-coverage metadata (`total_feature_count`, `populated_feature_count`, `imputed_feature_count`, `feature_coverage_percentage`, `low_feature_coverage`, `feature_coverage_warning`).
   - *Benign Short-Circuit*: `route_after_detection` routes `is_malicious=False` events directly to `END`, avoiding unnecessary investigation and response overhead.
3. **Threat Investigation Agent (`ThreatInvestigationAgent`)**: Queries historical `NetworkEvent` counts by `source_ip`, maps `attack_category` to MITRE ATT&CK tactics/techniques, generates an investigation summary, and explicitly lists unavailable external data without fabricating threat-intel lookups.
4. **Risk Assessment Agent (`RiskAssessmentAgent`)**: Computes an explainable `0–100` risk score (`confidence*40 + category_severity + min(15, repeated*3) + min(10, mitre*5)`).
5. **Incident Response Agent (`IncidentResponseAgent`)**: Evaluates security policies (protected-IP guardrails, `require_human_approval_for_high_risk=True`, `response_simulation_mode=True`) and executes simulated responses only when policy-allowed and approved by an `admin`.
6. **Reporting & Learning Agent (`ReportingLearningAgent`)**: Compiles structured incident reports and analyst feedback without modifying production model weights.

*Verification Scope Distinction*: The 6-agent workflow, RBAC (`require_ingestion_role`, admin-only approvals), PostgreSQL `network_events` schema (`503` preserved rows), and Suricata file/NDJSON ingestion are **implemented and tested offline/in isolated DBs**. Wazuh Indexer (`POST /wazuh-alerts-*/_search`) is **implemented and verified with mocked HTTP responses and offline NDJSON fixtures**, while **live Wazuh and Suricata daemon deployments have not been validated**.

---

## 5. Methodology

- **Dataset & Cleaning (`prepare_dataset.py`, `preprocessing.py`)**: CICIDS2017 `MachineLearningCVE` (`2,830,743` raw rows across 8 CSVs) cleaned and deduplicated on `(77 features, Label)` (`2,520,798` rows in `cicids2017_prepared.csv`). `SimpleImputer(strategy="median")`, `StandardScaler()`, and `LabelEncoder()` are fitted strictly on training splits.
- **Four Separate Evaluation Protocols** (reported independently in `results_tables.md`):
  1. *In-Distribution Baseline (Phase 8)*: `200,000` stratified sample, 80/20 split (`160k`/`40k`) + 5-fold CV (`latest_evaluation.json`).
  2. *Strict Unseen-Day Benign Generalization (Phase 10B/10C)*: `Monday` excluded from training; 7-day XGBoost evaluated on `494,407` eligible (`471,043` unique) Monday `BENIGN` rows after excluding `35,511` union `X_train` hashes.
  3. *Unseen Attack-Family Evaluation (Phase 11B/11C)*: `Tuesday` (`FTP-Patator`, `SSH-Patator`) excluded; 13-class XGBoost trained on 7 days (`152,390` train / `38,098` holdout) and collapsed to binary `ATTACK` vs `BENIGN` on `440,745` eligible (`419,760` unique) Tuesday rows after excluding `5,164` `X_train` overlaps.
  4. *`BENIGN`-Only Isolation Forest (Phase 12B)*: `IsolationForest(n_estimators=200, max_samples=256)` trained on `120,123` 7-day `BENIGN` rows, calibrated on `30,031` 7-day `BENIGN` validation rows (`0.1%`, `0.5%`, `1.0%` target FPR), and evaluated on the identical Tuesday eligible set.

---

## 6. Experimental Results

All verified tables are consolidated in [results_tables.md](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/documentation/research/phase15/results_tables.md):
- **In-Distribution (Table 1)**: `cicids2017_xgb_200k_clean` achieves `99.84%` holdout accuracy (`0.896985` macro F1, `0.000752` FPR) and `99.849%` 5-fold CV accuracy.
- **Unseen-Day Benign FPR (Table 2)**: Excluding Monday yields `0.0231%` FPR (`114 / 494,407`, specificity `99.9769%`) vs `0.0053%` (`26 / 494,407`) for the frozen active model that included Monday in training.
- **Unseen Attack-Family Recall (Tables 3 & 4)**: On Tuesday `FTP-Patator` (`7,938`) and `SSH-Patator` (`5,897`), closed-set 13-class XGBoost achieves `0.1446%` combined recall (`20 / 13,835`; `0.0126%` FTP, `0.3222%` SSH; `0.2185%` unique), while `BENIGN`-only Isolation Forest achieves `0.0%` recall (`0 / 13,835`) at `0.1%`–`1.0%` validation FPR (`ROC-AUC = 0.6900` all / `0.7457` unique).
- **Engineering & Security Verification (Table 5)**: Migration `001` preserved `503` PostgreSQL `network_events` rows; `62/62` backend `pytest` tests pass (`126.75s`); `6/77` Suricata (`7.79%`) and `1/77` Wazuh (`1.30%`) low-coverage warnings are verified.

---

## 7. Discussion

The divergence between `99.84%` in-distribution accuracy and `0.1446%` unseen attack-family recall demonstrates that **high closed-set classification accuracy does not imply generalization to novel attack families**. In `77`-dimensional single-flow feature space, low-to-moderate-rate `FTP-Patator` (`0` RST flags, median `4.04 s`) and `SSH-Patator` (`0` RST flags, median `2.48 s`) flows lie inside the dense `BENIGN` manifold; simultaneously, heavy-tailed `BENIGN` flows (`anomaly_score` up to `+0.2594`) dominate the Isolation Forest outlier tail above the calibrated `+0.1497`–`+0.2151` thresholds, leaving Patator flows (`max -0.0200`) undetected at practical FPRs. Furthermore, the multi-agent architecture provides operational triage, explainability, RBAC, and simulation safety, **not** an improvement in underlying ML detection recall (which was not claimed or tested as an ML accuracy gain).

---

## 8. Limitations and Future Work

1. **No Validated Zero-Day Detection**: Neither closed-set XGBoost (`0.1446%`) nor single-flow `IsolationForest` (`0.0%`) reliably detects unseen Patator attacks.
2. **No Live Wazuh or Suricata/Zeek Production Validation**: Wazuh Indexer retrieval was tested via mocks and offline fixtures (`Phase 13C-3` stopped at preflight because no local Wazuh deployment is present); Suricata was tested via uploaded files only.
3. **No Completed Temporal/Session-Level Experiments**: `MachineLearningCVE` CSVs lack `Source IP`, `Destination IP`, and `Timestamp` (Phases 12C–12D), and current PostgreSQL `network_events` (`503` rows) are 1-day test/CSV records with `100%` null `source_port` (Phase 12E).
4. **CICIDS2017 Day-Class Coupling & Feature Coverage**: Attack classes are isolated to single capture days, and sparse IDS payloads (`6/77` Suricata, `1/77` Wazuh) require explicit low-coverage warnings.

*Future Work*: Provision a multi-day (`>= 7` days) Suricata + Wazuh lab environment to run live ingestion (Phase 13C-3) and evaluate causal `[t - W, t]` session-level features for repeated brute-force detection.

---

## 9. Conclusion

We presented a verified six-agent LangGraph SOC architecture with hardened provenance-aware Suricata and Wazuh ingestion (`62/62` tests passing) alongside rigorous, leakage-free CICIDS2017 benchmarks. While the system reliably automates known-signature triage (`99.84%` in-distribution accuracy, `0.0231%` unseen-day benign FPR) under human-supervised simulation guardrails, our negative results on unseen attack families (`0.1446%` XGBoost, `0.0%` Isolation Forest) underscore the necessity of causal session-level telemetry and multi-day live validation before claiming open-set or zero-day detection.
