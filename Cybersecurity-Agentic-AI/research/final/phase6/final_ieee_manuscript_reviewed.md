# Agentic AI-Based Cybersecurity Monitoring, Explainable Investigation, and Policy-Bounded Response Simulation

**Manuscript Status:** **Reviewed Working Manuscript (Ready for Supervisor Review; see [submission_readiness_checklist.md](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/research/final/phase6/submission_readiness_checklist.md) for Conference Submission Gaps).**

---

## Abstract

Conventional intrusion detection systems (IDS) rely heavily on single-model flow classifiers that output opaque class labels without structured evidence separation, explainable risk rationale, or governed response workflows. This paper presents an implemented six-agent LangGraph cybersecurity monitoring, investigation, risk-scoring, and simulation-only incident response architecture built on FastAPI, React/Vite, PostgreSQL, and a 77-feature, 15-class XGBoost classifier (`cicids2017_xgb_200k_clean`) trained on CICIDS2017. To prevent misleading automation claims, the system enforces explicit separation between observed network telemetry, database-backed historical patterns, inferred machine-learning findings, unconfirmed category-based MITRE ATT&CK suggestions (awarded `0.0` risk points), and unavailable context, while restricting high-impact actions through role-based human-in-the-loop (HITL) approval, immutable audit logging (`approval_audit_logs`), and simulation-only execution (`is_actual_containment = False`). Empirical evaluation across four protocols demonstrates both engineering strengths and strict ML boundaries: on a `40,000`-flow stratified CICIDS2017 split, the frozen XGBoost model achieves `99.84%` accuracy and `0.000752` benign false-positive rate (FPR), yet macro F1 (`0.896985`) exposes severe minority-class weakness (`Web Attack - XSS` F1 = `0.3158`, `support = 11`). Removing `38` overlapping scaled `float32` rows (`n = 39,962`) yields `99.8449%` accuracy and `0.897022` macro F1. However, a 5-fold leave-one-capture-day-out (LODO) study across all `2,830,743` raw CICIDS2017 flows reveals that unseen-day binary attack recall collapses to `0.13%–28.17%` (`0.0` exact-class F1 on held-out attack families) and Thursday benign FPR spikes to `13.36%`. We conclude that while multi-agent orchestration, evidence separation, and policy-bounded simulation substantially improve SOC explainability and governance, closed-set flow classifiers trained on CICIDS2017 do not generalize across unseen capture days or novel attack families.

## Index Terms

Agentic AI, Intrusion Detection Systems, LangGraph, XGBoost, CICIDS2017, Explainable Risk Assessment, Human-in-the-Loop Security, Leave-One-Day-Out Evaluation.

---

## I. Introduction

Security Operations Centers (SOCs) face sustained alert fatigue when deploying standalone supervised machine-learning (ML) intrusion detection models. While gradient-boosted tree classifiers such as XGBoost [2] achieve high overall accuracy on benchmark flow datasets such as CICIDS2017 [1], single-model predictions suffer from three operational gaps: (1) lack of provenance separating raw observed telemetry from ML inferences and heuristic threat-intelligence mappings; (2) risk scores that conflate unconfirmed MITRE ATT&CK tags or isolated single events with corroborated threats; and (3) unsafe coupling between automated classification and containment actions.

To address these gaps, we implemented and evaluated a six-agent LangGraph [11] cybersecurity monitoring and response-simulation platform backed by PostgreSQL, FastAPI, and React/Vite. Rather than claiming autonomous real-world containment or zero-day detection, this work focuses on **verifiable governance, evidence transparency, and honest generalization auditing**. Specifically, our contributions are:
1. A six-agent LangGraph pipeline (`Monitoring`, `Detection`, `Investigation`, `Risk Assessment`, `Response`, and `Reporting`) with conditional benign early-exit (`2` agents vs. `6` agents), deterministic `event_uid` deduplication, and explicit `low_feature_coverage` tracking (`77` expected features).
2. Strict separation of investigation evidence into five structured categories, treating MITRE ATT&CK [8] mappings as unconfirmed category heuristics (`0.0` risk points) and safeguarding `RiskAssessmentAgent` against missing or `NaN` inputs.
3. Policy-bounded, simulation-only incident response (`is_actual_containment = False`) with RBAC-enforced admin approval, `approval_audit_logs`, accurate lifecycle states (`pending_approval` → `simulated_response` → `resolved` or `rejected`), and offline-only analyst feedback persistence.
4. A multi-protocol empirical evaluation (Phases 5, 5.1, 5.2, and 5.3) contrasting random-split, feature-deduplicated, seen-day disjoint, and 5-fold leave-one-capture-day-out (LODO) protocols across `2,830,743` CICIDS2017 flows.

---

## II. Related Work

Benchmark flow-based intrusion detection has relied extensively on CICIDS2017 [1], supervised tree ensembles such as XGBoost [2], and unsupervised anomaly baselines such as Isolation Forest [3]. Critically, Engelen et al. [4] demonstrated that CICIDS2017 contains flow-construction, duplicate-trace, and labeling artifacts that distort naive train/test evaluations. More broadly, Sommer and Paxson [5] established foundational challenges in applying closed-world ML classifiers to operational network intrusion detection, highlighting semantic gaps, extreme class imbalance, and vulnerability to unseen traffic distributions.

Recent SOC automation research explores multi-agent orchestration frameworks—such as AgentSOC [6]—that decompose triage, correlation, and reporting across specialized agents using stateful graph frameworks like LangGraph [11] and structured telemetry schemas including Suricata EVE JSON [9], Wazuh [10], and MITRE ATT&CK [8]. At the same time, Yang et al. [7] systematized trust-boundary and cascading-failure risks when multiple autonomous agents pass state and authority across components. Addressing both lines of work, our architecture enforces deterministic fallback, non-fabricated evidence boundaries, and human-in-the-loop response governance, paired with a rigorous cross-day generalization audit.

---

## III. Proposed System Architecture

The implemented system connects six specialized agents in a stateful LangGraph workflow (`backend/orchestrator/workflow.py`):
1. **Network Monitoring Agent (`MonitoringAgent`):** Validates and normalizes API payloads, CSV rows, Suricata EVE JSON [9] uploads, and Wazuh [10] NDJSON uploads with deterministic `event_uid` generation and strict timestamp validation.
2. **Threat Detection Agent (`ThreatDetectionAgent`):** Executes the frozen 15-class, 77-feature `XGBClassifier` (`active_model.joblib`, metadata `model_name = "cicids2017_xgb_200k_clean"`). Before median imputation, it counts finite populated features (flagging `low_feature_coverage = True` on partial telemetry such as Suricata `6/77` = `7.79%` or Wazuh `1/77` = `1.30%`). Benign predictions terminate the graph after 2 agents; malicious predictions invoke Agents 3–6.
3. **Threat Investigation Agent (`ThreatInvestigationAgent`):** Queries local database history by `source_ip` (`historical_events_from_source_ip`, `prior_malicious_detections_for_source_ip`) and produces five separated evidence blocks: `observed_network_evidence`, `historical_event_patterns`, `inferred_findings`, `suggested_mitre_mappings` (`is_confirmed_behavior = False`), and `unavailable_evidence`.
4. **Risk Assessment Agent (`RiskAssessmentAgent`):** Computes a transparent `0–100` score from ML confidence (`0–45` pts), attack category weight (`0–35` pts), and repeat-source history beyond the current event (`0–20` pts). Suggested MITRE ATT&CK [8] mappings contribute `0.0` points. Thresholds default to `Medium >= 40`, `High >= 65`, `Critical >= 85`.
5. **Incident Response Agent (`IncidentResponseAgent`):** Evaluates an explicit action allowlist and protected/loopback IP guardrails (`127.0.0.1`, `::1`, `0.0.0.0`). High-impact actions (`simulate_block_ip`) remain `pending` until an authenticated `admin` approves or rejects via `/api/incidents/{id}/approve` or `/reject`, recording `ApprovalAuditLog` entries. Execution occurs strictly in simulation mode (`host_firewall_modified = False`, `is_actual_containment = False`), setting incident status to `simulated_response` (never `contained`).
6. **Reporting & Learning Agent (`ReportingLearningAgent`):** Compiles `report_json` with separated evidence, risk rationale, live `approval_history`, and simulation verification. Authenticated analyst verdicts (`POST /api/feedback`) are stored for offline evaluation (`retraining_triggered = False`).

---

## IV. Methodology

We evaluate the system without altering the frozen production model (`active_model.joblib`, SHA-256 `80249007AD4D7AB6A78584CE3E5E615A7DA2DB9B39E761C3F7F7226779BAB8DE`) or PostgreSQL 19 records across four ML protocols and four system-level experiments (summarized in Tables I–VII and Figs. 1–7):
- **Protocol A (Phase 5 Random Split):** `80/20` stratified split (`160,000` train / `40,000` test, `random_state = 42`) of a `200,000`-row stratified sample from `cicids2017_prepared.csv` (`2,520,798` rows), with `SimpleImputer(median)`, `StandardScaler`, and `LabelEncoder` fitted exclusively on `X_train`.
- **Protocol B (Phase 5.1 Feature-Deduplicated Split):** Removes all `38` `X_test` rows whose scaled `float32` feature vector matches `X_train` (`n = 39,962`).
- **Protocol C (Phase 5.2 Seen-Day Disjoint Evaluation):** Evaluates frozen `active_model.joblib` on all `2,647,555` non-training rows across the 8 `MachineLearningCVE` CSVs (after verifying all 5 capture days contributed to `X_train`).
- **Protocol D (Phase 5.3 Leave-One-Capture-Day-Out, LODO):** Trains 5 independent research-only `XGBClassifier` models (`n_estimators = 200`, `max_depth = 6`, `random_state = 42`), each on a `200,000`-row stratified sample from 4 capture days (preprocessing fitted solely on those 4 days) and tested in `100,000`-row chunks on `100%` of the held-out day (`2,830,743` total raw rows across Monday–Friday).
- **System Experiments (Phases 5 & 5.1):** Investigation structural completeness (`n = 12`), risk scoring stability vs. pre-Phase-2 baseline (`n = 10`), RBAC & policy safety (`n = 12`), SQLite LangGraph workflow latency (`n = 20` real CICIDS2017 flows), and component ablations.

---

## V. Experimental Setup

- **Hardware & OS:** `11th Gen Intel(R) Core(TM) i5-1135G7 @ 2.40GHz` (`4` cores / `8` logical processors), `~7.79 GiB` RAM, Windows 11 (`10.0.26300-SP0`).
- **Software Stack:** Python `3.14.7`, `scikit-learn 1.9.0`, `xgboost 3.4.1`, `pandas 3.0.5`, FastAPI + SQLAlchemy, PostgreSQL `19.0` (port `5433`, `11` tables, `507` `network_events`, `16` `incidents` untouched), React/Vite frontend (`2094` modules built). Stateful tests executed against isolated in-memory SQLite sessions with deterministic template narratives (`llm_provider = "none"`).

---

## VI. Results and Discussion

### A. ML Detection & Leakage Audit (Phases 5 and 5.1)
On the `40,000`-flow stratified test split (Tables II–III, Figs. 1–2), `active_model.joblib` achieves `99.84%` (`0.998400`) accuracy, `0.998361` weighted F1, and `0.000752` benign FPR (`25 / 33,234` false positives; `870.0 ms` batch inference). However, **Macro F1 is `0.896985`** (`Macro Recall = 0.883903`) because `BENIGN` constitutes `83.09%` of test rows while minority classes degrade sharply: `Web Attack - XSS` (`support = 11`) achieves F1 `0.3158` (`7/11` misclassified as `Web Attack - Brute Force`), `Web Attack - Brute Force` (`support = 23`) achieves F1 `0.6957`, and `Heartbleed` (`support = 2`, F1 `1.0000`) lacks statistical power. Auditing `X_train` vs. `X_test` identified `38` scaled `float32` feature overlaps (`36` identical-label `BENIGN`, `2` conflicting-label rows); excluding them (`n = 39,962`) yields `0.998449` accuracy and `0.897022` macro F1.

### B. Seen-Day Disjoint vs. Leave-One-Capture-Day-Out (Phases 5.2 and 5.3)
Provenance inspection (Table I) confirms `active_model.joblib` drew training rows from all 8 files (`Monday–Friday`), meaning **zero capture days are unseen** by the frozen model. On `2,647,555` seen-day disjoint flows (Table IV, Fig. 5), per-day accuracy remains `0.995163–0.999753`, yet `Thursday-Morning` `Web Attack - XSS` (`support = 611`) drops to F1 `0.3565` and `Thursday-Afternoon` benign FPR rises to `0.003612`.

Crucially, true 5-fold LODO evaluation (Table V, Figs. 6–7) exposes severe cross-day failure. Because CICIDS2017 segregates attack families by capture day, held-out attack classes are absent from the 4-day training sets (`0.0` exact-class F1). Even under binary malicious-vs-benign evaluation (predicting *any* non-`BENIGN` class), unseen-day attack recall is **`0.1301%`** on Tuesday (`18 / 13,835`), **`0.7322%`** on Wednesday (`1,850 / 252,672`), **`0.3610%`** on Thursday (`8 / 2,216`, with **`BENIGN` FPR spiking to `13.3552%`**, `61,000 / 456,752` false positives), and **`28.1660%`** on Friday (`81,378 / 288,923`). Only Monday (`BENIGN`-only) maintains low FPR (`0.000338`). Consistent with [4] and [5], these results confirm that closed-set XGBoost trained on CICIDS2017 does not generalize to unseen capture days or novel attack families.

### C. Investigation, Risk Refinement, Response Safety, Latency, & Ablations
- **Investigation (`n = 12`, Table VII):** `12/12` outputs separated all 5 evidence categories and marked `is_confirmed_behavior = False`, flagging `4/4` low-coverage inputs and `1/1` unmapped category (`UnknownZeroDayProbe`) without fabricating intelligence.
- **Risk Assessment (`n = 10`, Fig. 3):** Eliminated `2/10` runtime crashes (`TypeError`/`ValueError`) and a `NaN -> 100.0 Critical` bug present in the legacy formula, removed `+10.0` MITRE score inflation, and held isolated single-event history contribution at `0.0`.
- **Response Safety (`n = 12`):** Verified `100%` enforcement of `401`/`403` RBAC gates, protected-IP blocking (`127.0.0.1`, `::1`, `0.0.0.0`), allowlist enforcement, and `os_firewall_untouched = True`.
- **Workflow Latency (`n = 20`, Fig. 4):** Warm-start SQLite latency averaged `34.91 ms` (P95 `42.36 ms`); cold-cache audit measured `252.09 ms` on event #1 and `31.41 ms` median (`43.88 ms` mean, P95 `55.82 ms`).
- **Ablation:** Removing DB correlation (`db = None`) reduced repeat-attacker risk score by `12.0` points (`85.25 Critical` → `73.25 High`).

---

## VII. Security, Safety, and Limitations

This prototype enforces `response_simulation_mode = True` and `is_actual_containment = False`; **no real firewall rules, external hosts, or live SOC systems are modified**. Key limitations remain:
1. No live Wazuh Indexer cluster or live Suricata daemon stream is deployed (sensor ingestion is validated via offline NDJSON uploads and mocked Indexer tests).
2. No human SOC analyst user study was conducted; Experiment 2 measures structural schema completeness rather than analyst decision efficacy.
3. Local SQLite timing (`n = 20`, no external LLM calls) cannot be extrapolated to production network throughput.
4. CICIDS2017 day-to-attack-family confounding prevents isolating temporal drift from unseen-attack novelty without multi-day recurring attacks or external datasets.

---

## VIII. Conclusion and Future Work

We presented and rigorously audited a six-agent LangGraph cybersecurity monitoring and response-simulation platform. While multi-agent evidence separation, zero-point MITRE heuristics, RBAC-audited HITL approvals, and simulation verification eliminate major explainability and governance hazards (`68` passing backend tests, `12/12` safety checks), our 5-fold LODO evaluation across `2,830,743` CICIDS2017 flows proves that closed-set flow classification fails on unseen days and unseen attacks (`0.13%–28.17%` binary recall, `13.36%` Thursday benign FPR). Future work will evaluate cross-dataset transfer (e.g., CICIDS2018 / UNSW-NB15), temporal/session feature engineering, live lab Wazuh/Suricata telemetry, and controlled analyst user studies.

---

## References

[1] I. Sharafaldin, A. H. Lashkari, and A. A. Ghorbani, "Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization," in *Proc. 4th Int. Conf. Information Systems Security and Privacy (ICISSP)*, 2018.  
[2] T. Chen and C. Guestrin, "XGBoost: A Scalable Tree Boosting System," in *Proc. 22nd ACM SIGKDD Int. Conf. Knowledge Discovery and Data Mining (KDD '16)*, 2016.  
[3] F. T. Liu, K. M. Ting, and Z.-H. Zhou, "Isolation Forest," in *2008 Eighth IEEE Int. Conf. Data Mining (ICDM)*, Pisa, Italy, 2008, pp. 413–422, doi: `10.1109/ICDM.2008.17`.  
[4] G. Engelen, V. Rimmer, and W. Joosen, "Troubleshooting an Intrusion Detection Dataset: the CICIDS2017 Case Study," in *2021 IEEE Security and Privacy Workshops (SPW)*, 2021, doi: `10.1109/SPW53761.2021.00009`.  
[5] R. Sommer and V. Paxson, "Outside the Closed World: On Using Machine Learning for Network Intrusion Detection," in *2010 IEEE Symposium on Security and Privacy*, Oakland, CA, USA, 2010, pp. 305–316, doi: `10.1109/SP.2010.25`.  
[6] J. Roy and S. K. Singh, "AgentSOC: A Multi-Layer Agentic AI Framework for Security Operations Automation," arXiv:`2604.20134` (`https://arxiv.org/abs/2604.20134`), 2026.  
[7] R. Yang, J. Xu, Z. Liu, N. Fendley, Y. Hong, Z. Li, and Y. Cao, "SoK: When Safe Agents Fail Together: The Security of Multi Agent LLM Systems," arXiv:`2609.00595` (`https://arxiv.org/abs/2609.00595`), 2026.  
[8] MITRE Corporation, "MITRE ATT&CK Knowledge Base." Available: `https://attack.mitre.org/`  
[9] Open Information Security Foundation (OISF), "Suricata User Guide — EVE JSON Output." Available: `https://docs.suricata.io/`  
[10] Wazuh, Inc., "Wazuh Documentation — Wazuh Indexer." Available: `https://documentation.wazuh.com/`  
[11] LangChain, Inc., "LangGraph Documentation." Available: `https://langchain-ai.github.io/langgraph/`
