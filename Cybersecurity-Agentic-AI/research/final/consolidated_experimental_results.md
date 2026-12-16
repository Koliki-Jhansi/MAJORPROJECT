# Consolidated Experimental Results — Agentic AI Cybersecurity Monitoring and Incident Response System

**Frozen Production Model:** `backend/trained_models/active_model.joblib` (`SHA-256: 80249007AD4D7AB6A78584CE3E5E615A7DA2DB9B39E761C3F7F7226779BAB8DE`)  
**Prepared Dataset:** `backend/dataset/prepared/cicids2017_prepared.csv` (`SHA-256: A13EE137AE4EEFCF2FDBC7376BE63CDDD7F0A97F901886DCF8BF22E410A141D9`)  
**Source Artifacts:** [phase5_all_experiments.json](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/documentation/research/phase5_evaluation/results/phase5_all_experiments.json), [phase5_1_audit_results.json](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/research/evaluation/phase5_1_audit_results.json), [phase5_2_results.json](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/research/evaluation/phase5_2/phase5_2_results.json), [phase5_3_results.json](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/research/evaluation/phase5_3/phase5_3_results.json)

---

## 1. Dataset and Model Description
- **Dataset:** CICIDS2017 (`MachineLearningCVE`, 8 CSV files across 5 capture days: Monday–Friday, `2,830,743` raw rows, `79` columns with no `Timestamp`, `Flow ID`, or `IP` columns; merged into `cicids2017_prepared.csv` with `2,520,798` deduplicated rows).
- **Frozen Model:** 15-class, 77-feature `XGBClassifier` (`cicids2017_xgb_200k_clean`) trained on an `80%` stratified sample (`160,000` train / `40,000` test from `200,000` rows, `random_state = 42`) with `SimpleImputer(median)`, `StandardScaler()`, and `LabelEncoder` fitted exclusively on `X_train`.
- **Environment:** Windows 11 (`10.0.26300`), `11th Gen Intel(R) Core(TM) i5-1135G7 @ 2.40GHz` (`4` cores / `8` logical processors), `~7.79 GiB` RAM, Python `3.14.7`, `scikit-learn 1.9.0`, `xgboost 3.4.1`, `pandas 3.0.5`, PostgreSQL 19 on port `5433` (`11` tables, `507` `network_events`, `16` `incidents` untouched).

---

## 2. Six-Agent Architecture and Workflow
*Implementation behavior (verified via code inspection and automated tests):*
1. **Network Monitoring (`MonitoringAgent`):** Normalizes API, CSV, Suricata EVE JSON, and Wazuh NDJSON telemetry with deterministic `event_uid` deduplication and strict timestamp validation.
2. **Threat Detection (`ThreatDetectionAgent`):** Runs frozen `active_model.joblib`, tracks populated vs. imputed features before imputation (`6/77` Suricata = `7.79%`, `1/77` Wazuh = `1.30%`), and flags `low_feature_coverage`. Benign predictions terminate after 2 agents; malicious predictions continue to Agents 3–6.
3. **Threat Investigation (`ThreatInvestigationAgent`):** Separates `observed_network_evidence`, `historical_event_patterns`, `inferred_findings`, `suggested_mitre_mappings` (`is_confirmed_behavior = False`), and `unavailable_evidence`.
4. **Risk Assessment (`RiskAssessmentAgent`):** Computes transparent `0–100` score from ML confidence (`0–45`), category severity (`0–35`), and repeat-source history (`0–20`), awarding `0.0` points for suggested MITRE tags.
5. **Incident Response (`IncidentResponseAgent`):** Policy-checked allowlist + protected-IP guardrails + admin-only HITL approval (`simulated_response` lifecycle, `is_actual_containment = False`, `ApprovalAuditLog`).
6. **Reporting & Feedback (`ReportingLearningAgent`):** Synchronizes report JSON, approval history, simulation verification, and offline-only analyst feedback (`retraining_triggered = False`).

---

## 3. Phase 5 Experiments Summary (Measured)
- **Exp 1 (ML Detection, `n = 40,000` held-out split):** Accuracy `0.998400` (`99.84%`), Weighted F1 `0.998361`, **Macro F1 `0.896985`**, Macro Precision `0.913200`, Macro Recall `0.883903`, Benign FPR `0.000752` (`25 / 33,234`), Batch inference `870.0 ms` (`0.02175 ms/flow`).
- **Exp 2 (Investigation Quality, `n = 12`):** `12/12` (`100%`) returned all 5 separated evidence sections; `12/12` marked `is_confirmed_behavior = False`; `4/4` low-coverage cases and `1/1` unmapped category flagged without fabricating intelligence.
- **Exp 3 (Risk Assessment, `n = 10`):** Refined agent reduced runtime exceptions from `2/10` (`TypeError`, `ValueError`) to `0/10`, fixed `NaN -> 100.0 Critical` bug (`28.0 Low`), and eliminated `+10.0` MITRE score inflation.
- **Exp 4 (Response Safety, `n = 12`):** `12/12` passed (`401` unauth, `403` analyst approve/reject/pre-approve, `200` admin -> `simulated_response`, `os_firewall_untouched = True`, `127.0.0.1` / `::1` / `0.0.0.0` and disallowed actions blocked).
- **Exp 5 (E2E Workflow, `n = 20`):** `20/20` (`100%`) completed (`0` errors; `10/10` benign -> 2 agents, `10/10` malicious -> 6 agents + incident).
- **Exp 6 (Ablations):** See Section 11.

---

## 4. Phase 5.1 Integrity Audit Findings (Measured)
- **38 `X_train`/`X_test` Scaled `float32` Overlaps (`0.095%` of `40,000`):** `36` identical-label (`BENIGN`) and `2` conflicting-label (`BENIGN`/`PortScan`, `DoS Hulk`/`BENIGN`) matches (`6` raw 77-feature duplicates due to `(features + label)` deduplication / dropped `Fwd Header Length.1`; `32` collapsed by `StandardScaler` + `float32`).
- **Feature-Deduplicated Split (`n = 39,962`):** Accuracy `0.998449`, Weighted F1 `0.998409`, **Macro F1 `0.897022`**, Benign FPR `0.000723` (removing overlaps slightly improves metrics).
- **Split Type:** Row-based stratified split across combined days, not session- or capture-day-based.

---

## 5. Phase 5.2 Frozen-Model Per-Day Evaluation (Measured)
- **Provenance Verdict:** `active_model.joblib` was trained on a 200k stratified sample from all 8 files (`Monday–Friday`), so **zero capture days are unseen** by the frozen model.
- **Seen-Day Disjoint Evaluation (`2,647,555` flows excluding `183,188` `X_train` matches):** Per-day accuracy `0.995163` (`Thursday-AM-WebAttacks`) to `0.999753` (`Monday`), `BENIGN` FPR `0.000151` (`Tuesday`) to `0.003612` (`Thursday-PM-Infiltration`). On `Thursday-AM`, `Web Attack - XSS` (`n = 611`) scored F1 `0.3565` and `Web Attack - Sql Injection` (`n = 4`) scored F1 `0.1395`.

---

## 6. Phase 5.3 Leave-One-Capture-Day-Out (LODO) Experiments (Measured)
Five **independent, research-only** `XGBClassifier` models (`200,000` stratified training rows from 4 days, preprocessing fitted exclusively on training days, evaluated in `100,000`-row chunks on `100%` of the held-out day, `2,830,743` total test rows):

| Held-Out Day | Test Rows | Train (s) / Inf (ms) | Accuracy | Weighted F1 | `BENIGN` FPR | Binary Unseen-Attack Recall |
| --- | --- | --- | --- | --- | --- | --- |
| **Monday** (`BENIGN` only) | `529,918` | `224.91s` / `14,558.06` | `0.999662` | `0.999831` | `0.000338` | N/A |
| **Tuesday** (`Patator` absent) | `445,909` | `182.25s` / `13,841.85` | `0.967536` | `0.953005` | `0.001484` | `0.1301%` (`18 / 13,835`) |
| **Wednesday** (`DoS*`/`Heartbleed` absent) | `692,703` | `141.19s` / `12,520.81` | `0.635160` | `0.494309` | `0.000123` | `0.7322%` (`1,850 / 252,672`) |
| **Thursday** (`Web*`/`Infiltration` absent) | `458,968` | `150.46s` / `8,544.03` | `0.862265` | `0.921576` | **`0.133552`** | `0.3610%` (`8 / 2,216`) |
| **Friday** (`Bot`/`PortScan`/`DDoS` absent) | `703,245` | `155.17s` / `14,501.61` | `0.589055` | `0.471102` | `0.000174` | `28.1660%` (`81,378 / 288,923`) |

---

## 7. Comparative Analysis Across Protocols
- **Random Split (Phase 5):** `99.84%` acc, `0.8970` Macro F1 — measures seen-day, within-distribution classification.
- **Seen-Day Disjoint (Phase 5.2):** `99.52%–99.98%` acc — confirms high majority-class fit on seen days, yet reveals weak `Web Attack - XSS` (`0.3565` F1) and `Bot` (`0.7579` recall).
- **True LODO (Phase 5.3):** `0.0` exact-class F1 on every held-out attack day; `0.13%–28.17%` binary unseen-attack recall; `13.36%` benign FPR spike on Thursday. Demonstrates that high CICIDS2017 random-split accuracy does **not** transfer to unseen capture days or novel attack families.

---

## 8. Minority-Class Detection Limitations
In Phase 5 (`n = 40,000`), `BENIGN` accounts for `83.09%` (`33,234`) of test rows, masking weak minority performance: `Web Attack - XSS` (`support = 11`, F1 `0.3158`, `7/11` misclassified as `Web Attack - Brute Force`), `Web Attack - Brute Force` (`support = 23`, F1 `0.6957`), `Web Attack - Sql Injection` (`support = 4`, F1 `0.7500`), `Bot` (`support = 31`, F1 `0.8214`), and `Heartbleed` (`support = 2`, F1 `1.0000`, too small for statistical generalization).

---

## 9. Risk Assessment and Response Safety Evaluation
Refined `RiskAssessmentAgent` eliminates MITRE score inflation (`0.0` pts), awards `0.0` history points on isolated single events, handles `NaN`/`None`/non-numeric inputs with `0` crashes, and preserves configurable `40/65/85` thresholds. Response safety passed `12/12` RBAC/policy checks with `is_actual_containment = False` and `os_firewall_untouched = True`.

---

## 10. Workflow Latency Results (`n = 20`, Local SQLite, No External LLM)
- **Warm-start (Phase 5):** Mean `34.91 ms`, P95 `42.36 ms` (`benign mean = 37.61 ms`, `malicious mean = 32.21 ms`).
- **Cold-cache audit (Phase 5.1):** Cold-start event #1 `252.09 ms`, Overall mean `43.88 ms`, **Median `31.41 ms`**, P95 `55.82 ms`, Min `27.49 ms`, Max `252.09 ms`. Not generalizable to production PostgreSQL/LLM throughput.

---

## 11. Ablation Findings
- **Context Capability Ablation (`db = None` in `InvestigationAgent`):** Drops repeat-attacker awareness (`historical_events_found`: `4 -> 1`) and lowers risk score by `12.0` points (`85.25 Critical -> 73.25 High`).
- **Safety Guardrail Dependency Tests:** Disabling protected-IP checks removes `127.0.0.1` protection; disabling HITL approval executes high-impact simulated actions (`approved` -> `simulated`) without admin review.

---

## 12. Limitations and Future Work
1. No live Wazuh Indexer, live Suricata stream, or real OS firewall containment (all response actions are simulated).
2. CICIDS2017 segregates attack families by day, confounding unseen-day and unseen-attack effects; cross-dataset evaluation (e.g., CICIDS2018 / UNSW-NB15) is needed.
3. Investigation quality was tested structurally (`n = 12`), not via human SOC analyst user studies or live LLM evaluation.
4. Minor unresolved discrepancy: `latest_evaluation.json` metadata records `model_name = "cicids2017_xgb_200k_clean"`, whereas `active_model.joblib` itself stores `model_name = null` (`exp1` printed `"model_name": null`).
