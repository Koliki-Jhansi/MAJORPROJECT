# Agentic AI-Based Autonomous Cybersecurity Monitoring and Incident Response

## 1. Abstract and Keywords

**Abstract—**Conventional intrusion detection systems (IDS) rely heavily on standalone supervised flow classifiers that produce opaque labels without structured evidence separation, explainable risk scoring, or governed response workflows. This paper presents the design, implementation, and empirical evaluation of an **Agentic AI-Based Autonomous Cybersecurity Monitoring and Incident Response** system built on a six-agent LangGraph state-graph architecture (`MonitoringAgent`, `DetectionAgent`, `InvestigationAgent`, `RiskAgent`, `ResponseAgent`, and `ReportingAgent`), backed by FastAPI, React/Vite, PostgreSQL 19, and a frozen 77-feature, 15-class XGBoost classifier (`cicids2017_xgb_200k_clean`) trained on CICIDS2017. Benign predictions terminate after two agents (`MonitoringAgent` and `DetectionAgent`), whereas malicious predictions traverse all six agents with explicit separation between observed telemetry, validated database history, inferred ML findings, unconfirmed category-based MITRE ATT&CK suggestions (`0.0` risk points), and unavailable evidence. Response actions are bounded by `RESPONSE_SIMULATION_MODE=True` (`is_actual_containment = False`), role-based access control (RBAC), and immutable approval audit logs. On a `40,000`-flow stratified CICIDS2017 holdout, the frozen XGBoost model achieves **`99.84%` accuracy**, **`99.84%` (`0.998361`) weighted F1**, and **`89.70%` (`0.896985`) macro F1**, with **`38` duplicate overlaps** (`36` identical-label `BENIGN` and `2` conflicting overlaps) identified between training and test splits. Strict day-held-out evaluations demonstrate the limits of closed-set flow classification: while an unseen-Monday model maintains a **`0.0231%`** benign false-positive rate (`114 / 494,407`), excluding Tuesday attack families yields **`0.1446%`** unseen attack-family recall (`20 / 13,835` Patator flows), and a `BENIGN`-only Isolation Forest baseline achieves **`0.0%` recall** at `0.1%–1.0%` validation false-positive-rate thresholds. We conclude that multi-agent orchestration and policy-bounded simulation substantially improve SOC explainability and governance, while honest cross-day generalization auditing remains essential.

**Keywords—**Agentic AI, Cybersecurity Monitoring, Incident Response Simulation, LangGraph, XGBoost, CICIDS2017, Explainable Risk Assessment, Human-in-the-Loop Security.

---

## 2. Introduction and Research Motivation

Modern Security Operations Centers (SOCs) must triage high-volume network telemetry while avoiding both alert fatigue and unsafe automated containment. Although supervised gradient-boosted trees such as XGBoost [2] achieve high aggregate accuracy on benchmark flow datasets such as CICIDS2017 [1], single-model IDS pipelines exhibit three critical limitations:
1. **Opaque Evidence Provenance:** Raw network observations, database correlations, ML inferences, and heuristic threat-intelligence tags are often conflated.
2. **Unbounded Risk Scoring:** Heuristic MITRE ATT&CK mappings or missing/unreliable source identities can artificially inflate incident severity.
3. **Unsafe Containment Coupling:** Connecting automated predictions directly to firewall or host isolation without human-in-the-loop (HITL) governance risks self-inflicted denial of service.

This work addresses these gaps through a six-agent LangGraph [11] SOC platform paired with rigorous, leakage-audited CICIDS2017 evaluations.

---

## 3. Related Work

Flow-based intrusion detection has been benchmarked extensively on CICIDS2017 [1] using supervised ensembles such as XGBoost [2] and unsupervised anomaly baselines such as Isolation Forest [3]. Engelen et al. [4] demonstrated that CICIDS2017 contains flow-construction, duplicate-trace, and labeling artifacts that inflate naive random-split metrics. Sommer and Paxson [5] established fundamental operational challenges in applying closed-world ML classifiers to network intrusion detection, including class imbalance and vulnerability to unseen traffic distributions.

Recent agentic SOC architectures such as AgentSOC [6] use stateful graph orchestrators like LangGraph [11] alongside structured telemetry schemas (Suricata EVE JSON [9], Wazuh [10], MITRE ATT&CK [8]). Yang et al. [7] systematized trust-boundary and cascading-failure risks in multi-agent systems. Our system combines stateful orchestration, non-fabricated evidence boundaries, and simulation-only HITL response governance with strict cross-day generalization auditing.

---

## 4. Problem Statement and Research Objectives

**Problem Statement:** How can an autonomous multi-agent SOC architecture provide explainable triage, policy-bounded response simulation, and auditable human oversight while honestly characterizing the generalization limits of a 77-feature CICIDS2017 XGBoost detector?

**Objectives:**
1. Implement a six-agent LangGraph workflow with conditional `BENIGN` short-circuiting (`2` agents vs. `6` agents).
2. Enforce five-part evidence separation, zero-point MITRE heuristics, and validated source-IP correlation.
3. Enforce RBAC-gated HITL approval and `RESPONSE_SIMULATION_MODE=True` (`is_actual_containment = False`).
4. Quantify in-distribution, feature-deduplicated, and unseen-day/unseen-attack-family performance without fabricating capabilities.

---

## 5. Dataset Description and Preprocessing

The frozen detection model (`cicids2017_xgb_200k_clean`, version `20261203T162339Z`) was trained on a `200,000`-row stratified sample (`160,000` train / `40,000` test, `random_state = 42`) from `cicids2017_prepared.csv` (`2,520,798` rows across 8 `MachineLearningCVE` CSV files spanning Monday–Friday, `2,830,743` raw flows). Preprocessing aligns `77` numeric flow features, replaces `inf`/`-inf` with `NaN`, and applies `SimpleImputer(strategy="median")`, `StandardScaler`, and `LabelEncoder` (`15` classes) fitted exclusively on `X_train`.

---

## 6. Proposed Six-Agent Architecture

Implemented in `backend/orchestrator/workflow.py`:
1. **`MonitoringAgent`:** Normalizes CSV, API, Suricata EVE JSON [9], and offline Wazuh [10] NDJSON inputs with deterministic `event_uid` deduplication and UTC timestamp validation.
2. **`DetectionAgent`:** Runs the frozen 77-feature XGBoost model (`active_model.joblib`) and computes pre-imputation feature coverage (`low_feature_coverage` flagged for partial telemetry such as Suricata `6/77` = `7.79%` or Wazuh `1/77` = `1.30%`). `BENIGN` predictions terminate the graph after 2 agents (unless `label_provenance="ids_alert"` triggers hybrid routing).
3. **`InvestigationAgent`:** Queries PostgreSQL history only when `source_ip` is valid and separates: (a) observed network evidence, (b) historical event patterns, (c) inferred ML findings, (d) suggested category-based MITRE ATT&CK [8] mappings (`is_confirmed_behavior = False`), and (e) unavailable evidence.
4. **`RiskAgent`:** Computes a `0–100` score from ML confidence (`0–45` pts), attack category weight (`0–35` pts), and validated repeat-source history (`0–20` pts); MITRE suggestions contribute `0.0` pts. Thresholds: `Medium >= 40`, `High >= 65`, `Critical >= 85`.
5. **`ResponseAgent`:** Selects policy-bounded simulated actions (`alert`, `notify_admin`, `simulate_block_ip`), blocks non-global/protected IP targets (`127.0.0.1`, `::1`, `0.0.0.0`, RFC 5737 documentation ranges), and requires `admin` approval for high-impact actions.
6. **`ReportingAgent`:** Persists structured `report_json`, `ApprovalAuditLog` references, and offline analyst feedback (`retraining_triggered = False`).

---

## 7. XGBoost Model and 77-Feature Input Design

The serialized bundle (`backend/trained_models/active_model.joblib`) encapsulates the `77` CICIDS2017 flow features, `SimpleImputer`, `StandardScaler`, `LabelEncoder` (`15` classes: `BENIGN`, `Bot`, `DDoS`, `DoS GoldenEye`, `DoS Hulk`, `DoS Slowhttptest`, `DoS slowloris`, `FTP-Patator`, `Heartbleed`, `Infiltration`, `PortScan`, `SSH-Patator`, `Web Attack - Brute Force`, `Web Attack - Sql Injection`, `Web Attack - XSS`), and `XGBClassifier`. On local CPU inference (100 warm runs), single-event prediction averages `8.94 ms` (`p95 = 15.54 ms`, `max = 19.06 ms`), and `500` sequential predictions complete in `4,724.98 ms` (`105.8 events/sec`).

---

## 8. Experimental Methodology and Evaluation Metrics

We evaluate the frozen model and auxiliary generalization experiments across four protocols:
- **In-Distribution Stratified Holdout (Phase 5):** `40,000` test flows (`160,000` train), measuring Accuracy, Weighted F1, Macro F1, Benign FPR, and per-class confusion matrix.
- **Feature-Deduplication Leakage Audit (Phase 5.1):** Identifies exact scaled `float32` feature-vector overlaps between `X_train` and `X_test`.
- **Strict Unseen-Day Benign & Attack-Family Protocols (Phases 10A–10C, 11B, 12B):** Excludes Monday (`494,407` eligible `BENIGN` rows) to measure unseen-day benign FPR; excludes Tuesday (`13,835` `FTP-Patator`/`SSH-Patator` flows) to evaluate unseen attack-family recall for XGBoost and a `BENIGN`-only Isolation Forest [3] baseline (`0.1%–1.0%` FPR thresholds).
- **5-Fold Leave-One-Capture-Day-Out (Phase 5.3):** Evaluates cross-day generalization across all `2,830,743` raw CICIDS2017 flows.

---

## 9. Results and Confusion Matrix

On the `40,000`-flow stratified CICIDS2017 holdout:
- **Overall Accuracy:** **`99.84%`** (`0.998400`)
- **Weighted F1:** **`99.84%`** (`0.998361`)
- **Macro F1:** **`89.70%`** (`0.896985`; Macro Recall `0.883903`)
- **Benign False-Positive Rate:** `0.0752%` (`25 / 33,234` false positives; `870.0 ms` batch inference)
- **Confusion Matrix & Minority-Class Highlights:** `BENIGN` (`support = 33,234`, `83.09%` of test rows) dominates aggregate scores, while minority classes show severe degradation: `Web Attack - XSS` (`support = 11`) achieves F1 **`0.3158`** (`7/11` misclassified as `Web Attack - Brute Force`), `Web Attack - Brute Force` (`support = 23`) achieves F1 `0.6957`, and `Heartbleed` (`support = 2`, F1 `1.0000`) lacks statistical power.
- **Leakage / Duplicate Audit:** **`38` duplicate feature-vector overlaps** were identified between `X_train` and `X_test` (`36` identical-label `BENIGN` rows and **`2` conflicting-label overlaps**). Removing all `38` overlaps (`n = 39,962`) yields `99.8449%` accuracy and `0.897022` macro F1.

---

## 10. Discussion: Macro F1, Weighted F1, FPR, and Class Imbalance

The `10.14`-percentage-point gap between **Weighted F1 (`99.84%`)** and **Macro F1 (`89.70%`)** directly reflects extreme class imbalance (`83.09%` `BENIGN`), where high precision/recall on majority classes masks minority-class failure (`Web Attack - XSS` F1 `0.3158`).

Furthermore, strict day-held-out experiments expose closed-set generalization limits:
- **Unseen Monday Benign FPR:** **`0.0231%`** (`114 / 494,407` rows) when Monday is excluded from training (`Phase 10B/10C`), confirming low false-alarm rates on clean normal traffic.
- **Unseen Attack-Family Recall:** **`0.1446%`** (`20 / 13,835` Tuesday Patator flows in `Phase 11B`), as `>99.78%` of unseen attack flows default to `BENIGN`.
- **Isolation Forest Baseline:** **`0.0%` recall** across `0.1%–1.0%` validation FPR thresholds (`ROC-AUC = 0.6900` in `Phase 12B`), because heavy-tailed `BENIGN` flows dominate the extreme outlier tail above Patator anomaly scores.
- **5-Fold LODO (`2,830,743` flows):** Unseen-day binary attack recall ranges from `0.1301%` (Tuesday) to `28.1660%` (Friday), while Thursday benign FPR spikes to `13.3552%` (`61,000 / 456,752` false positives).

---

## 11. Agent Workflow and Simulated Incident Response

Live PostgreSQL 19 verification (`1,480` `network_events`, `201` `incidents`, `202` `response_actions`, `3,788` `agent_execution_logs`) confirms:
- **BENIGN Short-Circuit (Event `#1406`):** `BENIGN` (`0.668` confidence) executed only `MonitoringAgent` (`0.717 ms`) and `DetectionAgent` (`14.978 ms`), skipping Agents 3–6.
- **Malicious Trace (Event `#1487` / Incident `#205` `INC-B7EA5583`):** `PortScan` (`0.967` confidence, `Medium` severity) executed all 6 agents (`0.308`, `10.425`, `5.099`, `0.13`, `0.16`, `0.1` ms), generating `notify_admin` (`auto_approved`, `simulation_mode = True`, `status = simulated_response`) and `1` `ApprovalAuditLog` entry.
- **Policy Enforcement:** `RESPONSE_SIMULATION_MODE=True` ensures `host_firewall_modified = False` and `is_actual_containment = False`.

---

## 12. Limitations and Threats to Validity

1. **No Zero-Day Detection:** Closed-set XGBoost (`0.1446%` unseen-attack recall) and `BENIGN`-only Isolation Forest (`0.0%` recall at `0.1%–1.0%` FPR) do not reliably detect novel attack families.
2. **No Live Wazuh Deployment or Real Containment:** Wazuh integration is validated via offline NDJSON uploads and mocked tests; all response actions are simulated.
3. **Partial Telemetry Coverage:** Suricata EVE (`6/77` features) and Wazuh (`0–1/77` features) trigger `low_feature_coverage` warnings.
4. **Local Evaluation Scope & Remaining Defects:** Performance tests (`4`/`8` concurrent workers, `~7.8 req/s` local ASGI) do not represent production scale; `2/131` legacy backend tests fail against tightened historical-correlation assertions, and live Chrome screenshots were blocked by missing `DevToolsActivePort`.

---

## 13. Conclusion and Future Work

We presented an **Agentic AI-Based Autonomous Cybersecurity Monitoring and Incident Response** system uniting a six-agent LangGraph workflow, 77-feature XGBoost detection, five-part evidence separation, RBAC-audited HITL approval, and simulation-only response execution. While the platform delivers strong governance and explainability alongside `99.84%` in-distribution accuracy, our cross-day and unseen-attack-family audits (`0.0231%` Monday FPR, `0.1446%` unseen attack recall, `0.0%` Isolation Forest recall) prove that closed-set flow classifiers cannot be deployed as zero-day detectors. Future work includes session-level temporal feature engineering, cross-dataset evaluation (CICIDS2018 / UNSW-NB15), live lab Wazuh/Suricata streaming, and controlled SOC analyst user studies.

---

## 14. References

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
