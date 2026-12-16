# Phase 5.1 — Research Evaluation Integrity Audit

**Audited Artifacts:**
- [run_phase5_experiments.py](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/documentation/research/phase5_evaluation/run_phase5_experiments.py)
- [phase5_all_experiments.json](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/documentation/research/phase5_evaluation/results/phase5_all_experiments.json)
- [preprocessing.py](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/ml/preprocessing.py)
- **Independent Audit Script & Results:** [run_phase5_1_audit.py](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/research/evaluation/run_phase5_1_audit.py), [phase5_1_audit_results.json](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/research/evaluation/phase5_1_audit_results.json)

No production application code, frozen XGBoost model (`active_model.joblib`, SHA-256 `80249007AD4D7AB6A78584CE3E5E615A7DA2DB9B39E761C3F7F7226779BAB8DE`), original datasets, Phase 5 results, or PostgreSQL 19 records were modified.

---

## 1. Audit of ML Data Leakage

### Investigation of the 38 Overlapping Feature Vectors (`X_train` vs. `X_test`)
- **Total test rows evaluated in Phase 5:** `40,000` (`20%` of `200,000` sampled rows, `random_state = 42`).
- **Overlapping feature rows (`X_test` matching `X_train` in scaled `float32` space):** `38` (`0.095%`).
  - **Matching rows with identical labels:** `36` (`BENIGN` in `X_test` matching `BENIGN` in `X_train`).
  - **Matching rows with conflicting labels:** `2` (`BENIGN` in `X_test` matching `PortScan` in `X_train`; `DoS Hulk` in `X_test` matching `BENIGN` in `X_train`).
- **Origin of duplicates:**
  - `6` rows in the raw `200,000`-row `float64` sample already had identical 77-feature vectors (because `preprocess_dataset` deduplicates on `(features + label)`, leaving conflicting-label rows intact, or rows differed only in the dropped `REDUNDANT_FEATURE_COLUMNS` column `Fwd Header Length.1`).
  - The remaining `32` overlaps arose after `StandardScaler` transformation and `float32` downcasting in `preprocessing.py` (lines 528–535), which collapsed near-identical flows into identical `float32` vectors.
- **Split granularity:** **Row-based** stratified random split (`train_test_split(..., test_size=0.2, random_state=42, stratify=y_raw)` on `cicids2017_prepared.csv`, which combines all 8 CICIDS2017 capture files). It is **not** session-based and **not** capture-day-based.
- **Preprocessing fit exclusivity:** Verified directly in `preprocessing.py` (lines 527–545) that `SimpleImputer(strategy="median")`, `StandardScaler()`, and `LabelEncoder()` are fitted **exclusively** on `X_train` / `y_train` (`fit_transform` on train; `transform` on test).
- **Feature/label leakage verdict:** No target label or post-split preprocessing leakage exists (`NON_FEATURE_COLUMNS` and `REDUNDANT_FEATURE_COLUMNS` are excluded). However, row-based random splitting across combined CICIDS2017 days introduces **same-day/same-session temporal correlation**, which inflates within-dataset generalization relative to unseen-day or unseen-attack evaluations.

### Separate Feature-Deduplicated Held-Out Evaluation (Preserving Phase 5 Results)
Excluding all `38` overlapping rows from `X_test` (`n = 39,962`) yields:

| Metric | Original Random Split (`n = 40,000`) | Feature-Deduplicated Split (`n = 39,962`) |
| --- | --- | --- |
| Accuracy | `0.998400` (`99.84%`) | `0.998449` (`99.8449%`) |
| Weighted F1 | `0.998361` | `0.998409` |
| Macro F1 | `0.896985` | `0.897022` |
| Macro Precision | `0.913200` | `0.913247` |
| Macro Recall | `0.883903` | `0.883929` |
| Benign FPR | `0.000752` | `0.000723` |

Removing the 38 overlapping rows does not degrade performance; metrics improve slightly because the 2 conflicting-label rows are removed.

---

## 2. Audit of Minority-Class Performance

Measured per-class performance from `phase5_all_experiments.json` (`n = 40,000`):

| Class | Precision | Recall | F1 Score | Support |
| --- | --- | --- | --- | --- |
| `BENIGN` | `0.9993` | `0.9992` | `0.9993` | `33,234` |
| `DoS Hulk` | `0.9982` | `0.9985` | `0.9984` | `2,742` |
| `DDoS` | `1.0000` | `0.9980` | `0.9990` | `2,031` |
| `PortScan` | `0.9883` | `0.9993` | `0.9938` | `1,439` |
| `DoS GoldenEye` | `0.9939` | `0.9939` | `0.9939` | `163` |
| `FTP-Patator` | `0.9895` | `1.0000` | `0.9947` | `94` |
| `DoS slowloris` | `0.9882` | `0.9882` | `0.9882` | `85` |
| `DoS Slowhttptest` | `1.0000` | `0.9639` | `0.9816` | `83` |
| `SSH-Patator` | `1.0000` | `1.0000` | `1.0000` | `51` |
| `Bot` | `0.9200` | `0.7419` | `0.8214` | `31` |
| `Web Attack - Brute Force` | `0.6957` | `0.6957` | `0.6957` | `23` |
| `Infiltration` | `1.0000` | `0.8571` | `0.9231` | `7` |
| `Web Attack - Sql Injection` | `0.7500` | `0.7500` | `0.7500` | `4` |
| `Web Attack - XSS` | `0.3750` | `0.2727` | `0.3158` | `11` |
| `Heartbleed` | `1.0000` | `1.0000` | `1.0000` | `2` |

- **`Web Attack - XSS` (`support = 11`):** Precision `0.3750`, Recall `0.2727`, F1 `0.3158`. In the confusion matrix, `7` of `11` XSS flows were misclassified as `Web Attack - Brute Force` and `1` as `BENIGN`. Flow-level statistics alone do not cleanly separate HTTP-layer XSS from HTTP brute force.
- **`Heartbleed` (`support = 2`):** Although F1 is `1.0000` (`2/2` correct), a 2-sample test set has zero statistical power and cannot support generalization claims for Heartbleed or rare exploits.
- **Class Imbalance & Macro F1 vs. Accuracy:** `BENIGN` represents `83.09%` (`33,234 / 40,000`) of test rows, and the top 4 classes represent `98.62%` (`39,446 / 40,000`). Accuracy (`99.84%`) is therefore dominated by majority classes and masks severe degradation on minority classes (`Web Attack - XSS` F1 = `0.3158`, `Web Attack - Brute Force` F1 = `0.6957`, `Bot` recall = `0.7419`). **Macro F1 (`0.896985`)** weights all 15 classes equally and is strictly more representative of multi-class detection performance than accuracy.

---

## 3. Audit of Investigation Quality (`Experiment 2`, `n = 12`)

The 12 documented cases test deterministic structural and boundary properties of `ThreatInvestigationAgent.run`:
1. **Schema Completeness (`12/12`, `100%`):** Verified presence of all 5 keys (`observed_network_evidence`, `historical_event_patterns`, `inferred_findings`, `suggested_mitre_mappings`, `unavailable_evidence`).
2. **Evidence Classification Separation (`12/12`, `100%`):** Verified observed telemetry stays isolated from ML predictions, DB history counts stay separate from static MITRE heuristics, and all MITRE mappings carry `is_confirmed_behavior = False`.
3. **Unsupported Inference Detection:** Verified `low_feature_coverage = True` (`4/12` cases) and `db_queried = False` (`1/12` case) append explicit gaps to `unavailable_evidence`, and unmapped category `UnknownZeroDayProbe` yields `tactics = ["Unmapped"]` without fabricating techniques.
4. **Factual Correctness Boundary (Important Limitation):** These 12 synthetic/DB-seeded checks verify **internal structural consistency**, **NOT** real-world SOC investigation accuracy or external threat-intelligence ground truth (and LLM narrative mode was not evaluated).

---

## 4. Audit of Workflow Timing (`Experiment 5`, `n = 20`)

- **Hardware & Software Environment (Directly Inspected):**
  - CPU: `11th Gen Intel(R) Core(TM) i5-1135G7 @ 2.40GHz` (`4` physical cores, `8` logical processors, `2419 MHz` max clock)
  - RAM: `8,362,713,088` bytes (~`7.79 GiB`)
  - OS / Python / Stack: `Windows-11-10.0.26300-SP0`, Python `3.14.7`, `scikit-learn 1.9.0`, `xgboost 3.4.1`, `pandas 3.0.5`, in-memory SQLite, deterministic template narrative (`llm_provider = "none"`).
- **Warm-Start vs. Cold-Start & Timing Boundaries:**
  - `t0 = time.perf_counter()` wraps `execute_and_persist_workflow(...)`, measuring input normalization, LangGraph traversal (`2` agents for benign, `6` for malicious), ML `predict()`, investigation, risk scoring, simulated response, reporting, and SQLite `commit()`.
  - In `run_phase5_experiments.py`, `active_model.joblib` had already been loaded into `_MODEL_CACHE` during Experiment 1 (**warm-start**): `n = 20`, mean `34.91 ms`, P95 `42.36 ms`.
  - In the independent `run_phase5_1_audit.py` run (starting with a cold `_MODEL_CACHE`):
    - **Cold-start event #1:** `252.09 ms` (includes disk load of `active_model.joblib`).
    - **Overall (`n = 20`):** Mean `43.88 ms`, **Median `31.41 ms`**, P95 `55.82 ms`, Min `27.49 ms`, Max `252.09 ms` (`benign median = 29.65 ms`, `malicious median = 33.58 ms`).
- **Scope Restriction:** This 20-flow single-process SQLite benchmark **cannot** be generalized to production network throughput, concurrent PostgreSQL I/O, or external LLM API latency.

---

## 5. Audit of Ablation Conclusions (`Experiment 6`)

- **Agent/Context Capability Ablation (Valid):**
  - **Ablation A (`db = None` in `InvestigationAgent`):** Directly measures loss of database correlation (`historical_events_found`: `4 -> 1`; `risk_score`: `85.25 Critical -> 73.25 High`, `-12.0` pts). Conclusion is supported by the experiment.
- **Safety Guardrail Dependency Tests (Policy Verification, Not Model Performance Ablations):**
  - **Ablation B (Protected IP `127.0.0.1` guardrail)** and **Ablation C (Human Approval Gate `approved = False` vs. `True`)** verify **authorization and safety-policy enforcement** (`policies.py` / RBAC). They demonstrate governance and availability protection rather than ML or investigation accuracy.

---

## 6. Confirmed Issues, Limitations, & Paper Readiness Assessment

### Confirmed Issues & Limitations
1. **Row-based CICIDS2017 split:** `99.84%` accuracy and `0.896985` macro F1 reflect a single row-stratified split (`38` scaled `float32` overlaps; `36` same-label, `2` conflicting-label), not unseen-day or unseen-attack generalization.
2. **Severe minority-class weakness:** `Web Attack - XSS` (`F1 = 0.3158`, `support = 11`) and `Heartbleed` (`support = 2`) cannot support strong rare-attack claims.
3. **Investigation evaluation scope:** Experiment 2 proves 5-part schema separation and non-fabrication, not real-world analyst utility or LLM narrative quality.
4. **Infrastructure absences:** Live Wazuh Indexer polling, live Suricata streaming, and live OS firewall containment were not executed.

### Research Paper Readiness Verdict
- **Suitable for a Research Paper (with Proper Framing):** **YES — Conditionally**, for an architectural/systems + empirical evaluation paper **provided** the authors:
  1. Report Macro F1 (`0.8970`) and per-class minority metrics alongside Accuracy (`99.84%`) and the feature-deduplicated split (`0.897022` Macro F1).
  2. Explicitly state the row-based CICIDS2017 limitation and distinguish it from prior Phase 10B/11B/12B unseen-day/unseen-attack experiments.
  3. Frame Experiment 2 as structural evidence-separation verification, Experiment 4 / Ablations B–C as safety-guardrail verification, and Experiment 5 as local warm-start/cold-start prototype latency (`n = 20`).
- **Additional Experiments Needed for Stronger Generalization Claims:**
  1. Capture-day-grouped / session-grouped cross-validation across all 15 classes (building on Phase 10B/11B).
  2. Live multi-host lab evaluation with an actual Wazuh Indexer + Suricata sensor deployment.
  3. Human-subject SOC analyst evaluation of investigation narratives and approval workflows.
