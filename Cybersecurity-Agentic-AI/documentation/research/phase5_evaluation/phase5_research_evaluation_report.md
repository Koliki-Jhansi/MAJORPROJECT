# Phase 5: Research Evaluation and Experimental Validation Report

**System:** Agentic AI-Based Autonomous Cybersecurity Monitoring and Incident Response System  
**Date:** 2026-12-08  
**Frozen Model Artifact:** `backend/trained_models/active_model.joblib` (`SHA-256: 80249007AD4D7AB6A78584CE3E5E615A7DA2DB9B39E761C3F7F7226779BAB8DE`)  
**Reproducible Runner:** [run_phase5_experiments.py](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/documentation/research/phase5_evaluation/run_phase5_experiments.py)  
**Raw Measured Results:** [phase5_all_experiments.json](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/documentation/research/phase5_evaluation/results/phase5_all_experiments.json)

---

## 1. Experimental Environment & Methodology

- **Hardware / OS / Runtime:** Windows-11-10.0.26300-SP0, 8 CPU cores, Python `3.14.7`, `scikit-learn 1.9.0`, `xgboost 3.4.1`, `pandas 3.0.5`.
- **Database State:** PostgreSQL 19 on port `5433` (`11` tables, `507` `network_events`, `16` `incidents`) remained completely unmodified; all stateful experiments ran against isolated in-memory SQLite sessions.
- **Reproducibility & Safety:** Fixed `random_state = 42`; frozen `active_model.joblib` and `cicids2017_prepared.csv` were never retrained or modified; response simulation remained enabled (`is_actual_containment = False`).

---

## 2. Experiment 1 — ML Detection Evaluation (Held-Out CICIDS2017 Split)

Evaluated the frozen 15-class, 77-feature XGBoost model on the `20%` (`40,000` rows) stratified held-out split (`train_rows = 160,000`, `random_state = 42`) without training on the test set.

| Metric | Measured Value | Notes |
| --- | --- | --- |
| Accuracy | `99.84%` (`0.998400`) | Across `40,000` held-out test flows |
| Weighted Precision / Recall / F1 | `0.998346` / `0.998400` / `0.998361` | Dominated by `BENIGN` (`83.09%` of test rows) |
| Macro Precision / Recall / F1 | `0.913200` / `0.883903` / `0.896985` | Exposes minority-class difficulty |
| False-Positive Rate (FPR) | `0.000752` (`0.0752%`) | `25` false positives out of `33,234` `BENIGN` flows |
| Batch Inference Speed | `870.0 ms` total (`0.02175 ms/flow`) | CPU inference on `40,000` flows |
| Exact Feature-Vector Overlap (`X_train` vs `X_test`) | `38` rows (`0.095%`) | Identical flow statistics present across sessions |

- **Class Imbalance & Minority-Class Findings:** Support ranges from `33,234` (`BENIGN`), `2,742` (`DoS Hulk`), and `2,031` (`DDoS`) down to `11` (`Web Attack - XSS`, F1 = `0.3158`), `7` (`Infiltration`, F1 = `0.9231`), `4` (`Web Attack - Sql Injection`, F1 = `0.7500`), and `2` (`Heartbleed`, F1 = `1.0000`).
- **Plots:** [exp1_ml_metrics.svg](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/documentation/research/phase5_evaluation/plots/exp1_ml_metrics.svg), [exp1_class_support_imbalance.svg](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/documentation/research/phase5_evaluation/plots/exp1_class_support_imbalance.svg).

---

## 3. Experiment 2 — Investigation Quality Evaluation

Evaluated `ThreatInvestigationAgent.run` across `12` documented cases (6 full-coverage DB-backed attack categories, Suricata `6/77` low-coverage, Wazuh `1/77` low-coverage, `db=None`, unmapped category `UnknownZeroDayProbe`, missing IP/features, and invalid confidence).

- **5-Section Evidence Separation Completeness:** `12 / 12` (`100.0%`) returned distinct `observed_network_evidence`, `historical_event_patterns`, `inferred_findings`, `suggested_mitre_mappings`, and `unavailable_evidence`.
- **MITRE Suggestion Discipline:** `12 / 12` (`100.0%`) explicitly marked `is_confirmed_behavior = False`.
- **Unsupported Inference Flagging:** All `4` low-coverage cases flagged `low_feature_coverage = True` and appended `complete_ml_feature_vector` to `unavailable_evidence`; `no_db_session` flagged `db_queried = False` and appended `historical_database_correlation`; `UnknownZeroDayProbe` returned `tactics = ["Unmapped"]` with `0` fabricated techniques.

---

## 4. Experiment 3 — Risk Assessment (Previous vs. Refined)

Evaluated `10` fixed scenarios comparing the pre-Phase-2 risk formula against the refined `RiskAssessmentAgent` ([exp3_risk_comparison.svg](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/documentation/research/phase5_evaluation/plots/exp3_risk_comparison.svg)).

| Scenario | Previous Score (Level) | Refined Score (Level) | Key Finding |
| --- | --- | --- | --- |
| `isolated_ddos_with_2_mitre` | `84.0` (`High`) | `75.5` (`High`) | Previous awarded `+10.0` MITRE pts & `+3.0` single-event pts; refined awards `0.0` |
| `isolated_ddos_no_mitre` | `74.0` (`High`) | `75.5` (`High`) | Refined score is invariant to suggested MITRE tags |
| `isolated_portscan_medium_border` | `44.0` (`Medium`) | `38.25` (`Low`) | Eliminates false escalation from single-event + MITRE suggestion |
| `repeated_ddos_5_events_3_malicious` | `96.0` (`Critical`) | `95.5` (`Critical`) | Meaningful historical repetition (`20.0/20` pts) drives escalation |
| `missing_confidence_none` | `TypeError` (crash) | `28.0` (`Low`) | Refined safely defaults missing confidence to `0.0` |
| `nan_confidence` | `100.0` (`Critical`) | `28.0` (`Low`) | Python `min(100.0, NaN)` previously produced `100.0` (`Critical` bug) |
| `out_of_range_confidence_1.8` | `93.0` (`Critical`) | `63.0` (`Medium`) | Refined clamps confidence to `[0.0, 1.0]` |
| `invalid_repeated_count_str` | `ValueError` (crash) | `66.0` (`High`) | Refined safely falls back on non-numeric count |

- **Exception Rate:** `2 / 10` crashes in previous formula vs. `0 / 10` in refined `RiskAssessmentAgent`.

---

## 5. Experiment 4 — Response Safety & Authorization

Executed `12` security, RBAC, and guardrail checks against FastAPI `TestClient`:
- **Passed:** `12 / 12` (`100.0%`).
- Verified `401` on unauthenticated `/api/response/simulate`, `403` for `analyst` on pre-approve, `/approve`, and `/reject`, `200` for `admin` producing `incident_status = "simulated_response"` (never `"contained"`), `is_actual_containment = False`, `os_firewall_untouched = True`, policy denials on `127.0.0.1`, `::1`, and `0.0.0.0`, and allowlist denial on `real_iptables_drop`.

---

## 6. Experiment 5 — End-to-End LangGraph Workflow

Executed `20` real CICIDS2017 flows (`10` `BENIGN`, `10` malicious across `DDoS`, `PortScan`, `FTP-Patator`, `DoS Hulk`) through `execute_and_persist_workflow` ([exp5_workflow_latency.svg](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/documentation/research/phase5_evaluation/plots/exp5_workflow_latency.svg)):
- **Completion Rate:** `20 / 20` (`100.0%`), `0` errors.
- **Routing Accuracy:** `10 / 10` benign flows executed `2` agents (`MonitoringAgent`, `DetectionAgent`) with `0` incidents created; `10 / 10` malicious flows executed all `6` agents and created `10` incidents.
- **Latency:** Benign mean `37.61 ms`, Malicious mean `32.21 ms`, Overall mean `34.91 ms`, Overall P95 `42.36 ms` (note: local XGBoost + SQLite without external LLM network calls).

---

## 7. Experiment 6 — Ablation Study

Evaluated a fixed repeated-attacker scenario (`4` prior events from `203.0.113.88`, `DDoS`, `confidence = 0.85`):
1. **Baseline (Full System):** `historical_events_found = 4`, `risk_score = 85.25` (`Critical`), `approval_status = "pending"`, `127.0.0.1` blocked by policy (`False`).
2. **Ablation A (`db=None` in InvestigationAgent):** `historical_events_found = 1`, `risk_score = 73.25` (`High`) — a **`-12.0` point drop**, demonstrating DB correlation is required to detect repeat-source escalation.
3. **Ablation B (Policy Guardrails Disabled):** Without `policies.py`, loopback/infrastructure IPs such as `127.0.0.1` would not be rejected, risking host self-DoS.
4. **Ablation C (Human Approval Gate Disabled):** Setting `requires_approval = False` / `approved = True` transitions `simulate_block_ip` directly from `pending` to `approved` + `simulated` without admin oversight.

---

## 8. Limitations & Infrastructure Scope

- **Measured vs. Assumed:** All metrics above were directly measured from the held-out CICIDS2017 split, `TestClient` API calls, and LangGraph executions; no external threat intelligence or live sensor hardware was simulated as live.
- **Infrastructure Not Available in This Environment:** Live multi-host Wazuh Indexer polling, live Suricata daemon streaming, and live OS firewall enforcement require external infrastructure and were intentionally excluded from live execution (tested via offline uploads, mocked Indexer responses, and simulation-only verification).
- **Dataset Generalization:** As documented in earlier phases, CICIDS2017 single-split accuracy (`99.84%`) reflects within-dataset stratified evaluation and does not imply zero-day or cross-network generalization without domain adaptation.
