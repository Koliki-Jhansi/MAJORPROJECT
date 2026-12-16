# Phase 7 — IEEE Conference Submission-Readiness Audit

**Primary Manuscript Audited:** [final_ieee_manuscript_reviewed.md](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/research/final/phase6/final_ieee_manuscript_reviewed.md)  
**Supporting Artifacts Inspected (Strictly Read-Only):**
- [consolidated_experimental_results.md](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/research/final/consolidated_experimental_results.md)
- [research_claims_and_limitations.md](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/research/final/research_claims_and_limitations.md)
- [figure_and_table_inventory.md](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/research/final/figure_and_table_inventory.md)
- [phase6_reference_verification.md](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/research/final/phase6/phase6_reference_verification.md), [phase6_metadata_discrepancy.md](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/research/final/phase6/phase6_metadata_discrepancy.md), [submission_readiness_checklist.md](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/research/final/phase6/submission_readiness_checklist.md)
- Phase 5–5.3 JSON outputs (`phase5_all_experiments.json`, `phase5_1_audit_results.json`, `phase5_2_results.json`, `phase5_3_results.json`)

No source code, datasets, frozen model (`active_model.joblib`), experiment outputs, or existing manuscripts were modified.

---

## 1. Numerical Verification Against Underlying Result Files

Every quantitative claim in `final_ieee_manuscript_reviewed.md` was cross-checked against its source JSON:

| Manuscript Claim | Verified JSON Value | Source File | Status |
| --- | --- | --- | --- |
| Phase 5 random split (`n=40,000`): Accuracy `99.84%`, Weighted F1 `0.998361`, Macro F1 `0.896985`, Macro Recall `0.883903`, Benign FPR `0.000752` (`25/33,234`), Batch inference `870.0 ms` | Exact match (`0.9984`, `0.998361`, `0.896985`, `0.883903`, `0.000752`, `25`/`33,234`, `870.0`) | `phase5_all_experiments.json` | **PASS** |
| `Web Attack - XSS` (`support=11`): F1 `0.3158` (`7/11` misclassified as `Web Attack - Brute Force`); `Web Attack - Brute Force` (`support=23`): F1 `0.6957`; `Heartbleed` (`support=2`): F1 `1.0000` | Exact match | `phase5_all_experiments.json` | **PASS** |
| Phase 5.1 deduplicated split (`n=39,962`, removing `38` overlaps: `36` same-label, `2` conflicting): Accuracy `0.998449`, Macro F1 `0.897022` | Exact match | `phase5_1_audit_results.json` | **PASS** |
| Phase 5.2 seen-day disjoint (`n=2,647,555`): Acc `0.995163–0.999753`, `Thursday-AM` XSS (`support=611`) F1 `0.3565`, `Thursday-PM` FPR `0.003612` | Exact match (`sum(evaluated_rows) = 2,647,555`) | `phase5_2_results.json` | **PASS** |
| Phase 5.3 LODO (`n=2,830,743` across 5 folds): Binary recall `0.1301%` (Tue `18/13,835`), `0.7322%` (Wed `1,850/252,672`), `0.3610%` (Thu `8/2,216`), `28.1660%` (Fri `81,378/288,923`); Thu FPR `13.3552%` (`61,000/456,752`); Mon FPR `0.000338` | Exact match (`sum(test_total_rows) = 2,830,743`) | `phase5_3_results.json` | **PASS** |
| Workflow latency (`n=20`): warm-start mean `34.91 ms` (P95 `42.36 ms`); cold-start `#1 = 252.09 ms`, median `31.41 ms`, mean `43.88 ms`, P95 `55.82 ms` | Exact match | `phase5_all_experiments.json`, `phase5_1_audit_results.json` | **PASS** |
| `model_name = "cicids2017_xgb_200k_clean"`, SHA-256 `80249007AD4D7AB6A78584CE3E5E615A7DA2DB9B39E761C3F7F7226779BAB8DE` | Exact match in `bundle["metadata"]` | `active_model.joblib`, `phase6_metadata_discrepancy.md` | **PASS** |

---

## 2. Unresolved Methodological Issues

1. **Thursday LODO `BENIGN` False-Positive Spike (`13.3552%`, `61,000 / 456,752`):**
   - Inspecting Thursday's raw confusion matrix row in `phase5_3_results.json` reveals that **`60,753` of the `61,000` false positives (`99.60%`) were misclassified as `PortScan`** (with `107` as `DoS Hulk`, `55` as `Bot`, `37` as `SSH-Patator`, `19` as `DDoS`, `11` as `DoS Slowhttptest`, `9` as `DoS GoldenEye`, `8` as `FTP-Patator`, and `1` as `DoS slowloris`).
   - *Methodological implication:* When Thursday is held out, benign Thursday background flows overlap strongly with Friday's `PortScan` decision boundary in `StandardScaler` feature space. Neither probability-threshold calibration nor class-prior adjustment was evaluated to diagnose whether this is boundary shift or uncalibrated softmax overconfidence.
2. **Training/Test Separation & CICIDS2017 Day-to-Class Confounding:**
   - In `MachineLearningCVE`, `Monday–Friday` lack timestamps, session IDs, and IP addresses. Furthermore, every attack family appears on only one capture day, so LODO simultaneously holds out the capture day **and** the attack class—making it impossible to separate temporal benign drift from unseen-attack novelty using CICIDS2017 alone.
3. **Feature Overlap in Random Split & Training Budget in LODO:**
   - Phase 5 (`40,000` test rows) contained `38` scaled `float32` overlaps (`36` identical-label, `2` conflicting-label) because `preprocessing.py` deduplicates on `(features + label)` in `float64` prior to `float32` scaling.
   - Phase 5.3 trained each LODO fold on a `200,000`-row stratified sample of the 4 training days (matching `active_model.joblib`'s training budget for memory safety on 8 GiB RAM) rather than all `~2.1M–2.4M` training-day rows.
4. **Synthetic Investigation & Small-Sample Latency:**
   - Experiment 2 (`n = 12`) tests deterministic schema separation rather than real-world factual accuracy; Experiment 5 (`n = 20`) measures single-process SQLite with `llm_provider = "none"`.

---

## 3. Research Novelty & Evidence Gaps

- **Where Genuine Contribution Exists:** Most LangGraph/LLM SOC prototypes omit negative generalization audits and inflate risk scores with unconfirmed MITRE tags. Combining (a) strict 5-part evidence separation with `0.0`-point MITRE heuristics, (b) auditable RBAC HITL simulation (`is_actual_containment = False`), and (c) an honest LODO negative-result audit is a solid **systems + empirical-audit** contribution.
- **Claims Lacking Sufficient Experimental Evidence for a Top IEEE Conference:**
  - Any implication that the 6-agent architecture *improves* SOC analyst accuracy, triage time, or false-positive handling in practice (no user study or LLM-vs-template comparison exists).
  - Any claim about anomaly/unseen-attack mitigation (the paper critiques closed-set XGBoost's LODO failure without testing a baseline anomaly detector or open-set method in Phase 5.3).

---

## 4. IEEE Conference Structure & Technical Depth Assessment

- **Strengths:** Correct IEEE section order (`Abstract`, `Index Terms`, Sections `I–VIII`, `References`), accurate quantitative reporting (Macro F1 + per-class + FPR + LODO), conservative safety framing, and zero fabricated claims.
- **Critical Structural Gaps:**
  1. **No Embedded Tables or Figures:** The manuscript references `"Tables I–VII and Figs. 1–7"`, but **none** are embedded inside `final_ieee_manuscript_reviewed.md` (they reside in external inventory/results files). An IEEE conference manuscript must be self-contained.
  2. **Missing Architecture Diagram:** A six-agent LangGraph state-transition diagram (showing the 2-agent benign exit vs. 6-agent malicious path and HITL approval gate) is absent from the manuscript.
  3. **Insufficient Depth in Section V/VI:** At ~2,200 words without embedded tables/figures, it is shorter than a standard 6–8 page double-column IEEE conference paper.

---

## 5. Missing Baseline Comparisons & Experiments

1. **Multi-Algorithm Baselines in Phase 5 & Phase 5.3:** No comparison against Random Forest, LightGBM, MLP/Logistic Regression, or unsupervised anomaly baselines (e.g., Isolation Forest / One-Class SVM) on the exact same `40,000`-row split and 5-fold LODO protocol.
2. **External Cross-Dataset Generalization:** No evaluation on an independent corpus (e.g., CICIDS2018 or UNSW-NB15) where attack families recur across multiple capture days.
3. **LLM vs. Deterministic Narrative Comparison:** `ThreatInvestigationAgent` supports LLM narratives, but only `llm_provider = "none"` was evaluated.
4. **PostgreSQL Concurrent Throughput Benchmark:** Only single-process SQLite (`n = 20`) was timed; live PostgreSQL 19 (`5433`) end-to-end API latency under concurrent requests was not benchmarked.
5. **Human Analyst Evaluation:** No usability or decision-quality study with human analysts.

---

## 6. Unsupported Claims, Reference Audit, & Terminology Consistency

- **Unsupported Claims:** None found — `final_ieee_manuscript_reviewed.md` cleanly avoids zero-day, live-sensor, real-containment, and user-study claims.
- **Reference Audit (`[1]`–`[11]`):**
  - `[1]`–`[5]` are peer-reviewed IEEE/ACM publications, though `[1]`, `[2]`, and `[4]` should have complete **page numbers** added for IEEE bibliography compliance.
  - `[6]` (`arXiv:2604.20134`, 2026) and `[7]` (`arXiv:2609.00595`, 2026) are **non-peer-reviewed preprints** dated 2026; reviewers at strict IEEE venues may prefer peer-reviewed proceedings citations where available.
  - `[8]`–`[11]` are official documentation URLs and should include **access dates** in IEEE format.
- **Terminology Consistency:** Consistent across Abstract, Results, and Conclusion (`simulated_response`, `is_actual_containment = False`, `cicids2017_xgb_200k_clean`), except the missing embedded tables/figures referenced by number (`Tables I–VII`, `Figs. 1–7`).

---

## 7. Current Readiness Verdict & Action Plan

### Current Readiness Verdict
**NOT READY FOR IEEE CONFERENCE SUBMISSION.**  
The manuscript is **ready for academic supervisor review** and suitable as a **capstone/thesis technical report**, but **blocked from competitive IEEE conference submission** by missing embedded tables/figures, missing multi-model baselines, single-dataset CICIDS2017 confounding, and lack of human-subject or live-sensor evaluation.

### Critical Issues Blocking Submission
1. `final_ieee_manuscript_reviewed.md` references `Tables I–VII` and `Figs. 1–7` that are **not embedded** in the manuscript.
2. Zero comparative ML baselines (RF, MLP, Isolation Forest) under the same Phase 5 / Phase 5.3 LODO protocols.
3. Thursday LODO `13.36%` benign FPR (`60,753` false `PortScan` predictions) lacks a calibration/root-cause mitigation experiment.
4. Single-dataset CICIDS2017 scope (day-to-class confounding) without external dataset validation or analyst study.

### Recommended Experiments & Manuscript Revisions
- **Experiments:** (1) Run RF + Isolation Forest baselines on Phase 5 (`n=40,000`) and 5-fold LODO (`2.83M`); (2) test confidence-threshold calibration on Thursday LODO to explain/reduce the `60,753` `PortScan` false positives; (3) run a PostgreSQL 19 API latency benchmark (`n>=100`); (4) if feasible, add CICIDS2018 cross-dataset validation or a small blinded analyst review study (`n>=3–5` reviewers).
- **Manuscript Revisions:** (1) Embed Tables I–VII, a LangGraph architecture diagram, and key plots directly into the manuscript; (2) expand Section VI-B with the `60,753` Thursday `PortScan` false-positive breakdown; (3) add IEEE page numbers to `[1]`, `[2]`, `[4]` and access dates to `[8]`–`[11]`, and replace or supplement `2026` arXiv preprints `[6]`–`[7]` with peer-reviewed citations if required by the target CFP.

### Prioritized Action Plan
1. **Priority 1 (Required Before Any Submission):** Embed Tables I–VII, Figs. 1–7, and a six-agent LangGraph architecture diagram into the manuscript; fix bibliography formatting (page numbers + URL access dates).
2. **Priority 2 (High Impact / Low Cost):** Run RF + Isolation Forest baselines on Phase 5 & Phase 5.3 LODO + Thursday `PortScan` threshold analysis + PostgreSQL 19 concurrent API latency benchmark.
3. **Priority 3 (Target Venue Dependent):** Add cross-dataset evaluation (CICIDS2018) and/or a small controlled analyst evaluation study, then format into IEEE `IEEEtran` LaTeX template.
