# Unknown Attack Detection & Minority-Class Generalization Report

**Script:** `research/evaluation/unknown_attack_study/run_unknown_and_minority_study.py`  
**Raw Results:** `research/evaluation/unknown_attack_study/unknown_and_minority_results.json`  
**Runtime:** `456.15 s`  
**Production Impact:** None — `backend/trained_models/active_model.joblib`, `backend/orchestrator/workflow.py`, `backend/agents/detection_agent.py`, and PostgreSQL 19 records were **not** modified.

---

## Task 1: Duplicate-Aware Evaluation & Overlap Audit

Auditing the `200,000`-row balanced CICIDS2017 sample and the Phase 5 split:

| Metric | Measured Value |
| --- | ---: |
| Sample rows audited | 200,000 |
| Exact raw 77-feature duplicate rows | 134 |
| Conflicting raw feature groups (same 77 features, different labels) | 3 |
| Phase 5 scaled `float32` train/test overlaps | 38 |
| — Same-label overlaps | 36 |
| — Conflicting-label overlaps | 2 |
| Feature-deduplicated split: Train rows | 127,913 |
| Feature-deduplicated split: Validation rows | 31,979 |
| Feature-deduplicated split: Test rows | 39,974 |
| Deduplicated split train/test `float32` overlap | 3 |

---

## Task 2: Unknown Attack Detection (Calibrated on Validation, Tested on Unseen Days)

Thresholds were calibrated strictly on the validation split (targeting 1% and 2% validation `BENIGN` false-positive rates) without touching `Monday` or `Tuesday`:

- `conf_thresh_1pct`: `0.982084`, `conf_thresh_2pct`: `0.991485`
- `iso_thresh_1pct`: `-0.000867`, `iso_thresh_2pct`: `-0.044636`
- `pca_thresh_1pct`: `0.511939`, `pca_thresh_2pct`: `0.308345`

### Unseen `Monday` (`529,918` `BENIGN` flows, `0` attacks)

| Detector | `BENIGN` FPR | Flagged `BENIGN` |
| --- | ---: | ---: |
| `xgb_only` (baseline) | 0.0462% (0.000462) | 245 |
| `conf_1pct` | 0.8586% (0.008586) | 4,550 |
| `conf_2pct` | 1.8427% (0.018427) | 9,765 |
| `iso_1pct` | 0.2687% (0.002687) | 1,424 |
| `iso_2pct` | 1.1802% (0.011802) | 6,254 |
| `pca_1pct` | 1.0817% (0.010817) | 5,732 |
| `pca_2pct` | 1.6723% (0.016723) | 8,862 |

### Unseen `Tuesday` (`432,074` `BENIGN` flows, `13,835` unseen `FTP-Patator` / `SSH-Patator` attacks)

| Detector | `BENIGN` FPR | Flagged `BENIGN` | Unknown-Attack Recall | Flagged Attacks |
| --- | ---: | ---: | ---: | ---: |
| `xgb_only` (baseline) | 0.4129% (0.004129) | 1,784 | 0.1156% (0.001156) | 16 |
| `conf_1pct` | 2.4401% (0.024401) | 10,543 | 8.6809% (0.086809) | 1,201 |
| `conf_2pct` | 3.5718% (0.035718) | 15,433 | 20.0578% (0.200578) | 2,775 |
| `iso_1pct` | 0.6272% (0.006272) | 2,710 | 0.1156% (0.001156) | 16 |
| `iso_2pct` | 1.5282% (0.015282) | 6,603 | 0.1156% (0.001156) | 16 |
| `pca_1pct` | 1.4657% (0.014657) | 6,333 | 0.1301% (0.001301) | 18 |
| `pca_2pct` | 2.1392% (0.021392) | 9,243 | 0.1301% (0.001301) | 18 |

### Interpretation
- **Unsupervised OOD detectors (`IsolationForest`, `PCA` reconstruction):** Failed to detect unseen `FTP-Patator` / `SSH-Patator` (`0.1156%`–`0.1301%` recall, only `0`–`2` extra flows beyond `xgb_only`), while increasing `BENIGN` false alarms to `2,710`–`9,243` on Tuesday (`1,424`–`8,862` on Monday). In aggregate 77-feature flow space, unseen brute-force Patator flows sit inside the normal traffic manifold.
- **Confidence gating (`conf_1pct`, `conf_2pct`):** Increased unseen Patator recall from `0.12%` to `8.68%` (`1,201/13,835`) and `20.06%` (`2,775/13,835`), but raised Tuesday `BENIGN` false positives to `10,543` (`2.44%`) and `15,433` (`3.57%`) — roughly **5.6× to 8.8× more false `BENIGN` alerts than true unknown attacks detected** — while ~`79.9%` of unseen Patator flows still received `BENIGN` confidence above `0.991485`.

---

## Task 3: Minority-Class Comparison (Real Representative Data + Bounded Weighting)

### A. On Deduplicated `200k` Test Split (`39,974` rows)
*(Note: `active_model` was originally trained on the `200k` sample, whereas `rep_minority_model` was trained strictly on the deduplicated+representative split without test overlap.)*

| Model | Accuracy | Macro F1 | Weighted F1 | `BENIGN` FPR |
| --- | ---: | ---: | ---: | ---: |
| `active_model` | 0.999300 | 0.992539 | 0.999302 | 0.000572 |
| `rep_minority_model` | 0.998624 | 0.955553 | 0.998690 | 0.001385 |

### B. On Representative Unseen Minority Test Split (Real Thursday Web Attacks + Minority Classes)

| Model | Accuracy | Macro F1 | Weighted F1 | `BENIGN` FPR |
| --- | ---: | ---: | ---: | ---: |
| `active_model` | 0.993278 | 0.892171 | 0.992925 | 0.000537 |
| `rep_minority_model` | 0.995446 | 0.926672 | 0.995251 | 0.001313 |

Per-class breakdown on `on_representative_minority_test`:

| Class (Support) | `active_model` (P / R / F1) | `rep_minority_model` (P / R / F1) |
| --- | --- | --- |
| `Web Attack - XSS` (130) | 0.4301 / 0.3077 / 0.3587 | 0.4886 / 0.3308 / 0.3945 |
| `Web Attack - Sql Injection` (4) | 0.3333 / 1.0000 / 0.5000 | 1.0000 / 0.7500 / 0.8571 |
| `Web Attack - Brute Force` (294) | 0.7428 / 0.7857 / 0.7636 | 0.7396 / 0.8503 / 0.7911 |
| `Infiltration` (7) | 1.0000 / 0.8571 / 0.9231 | 1.0000 / 0.8571 / 0.9231 |
| `Heartbleed` (2) | 1.0000 / 1.0000 / 1.0000 | 1.0000 / 1.0000 / 1.0000 |

- Adding representative real minority samples with bounded weighting improved Macro F1 on the larger unseen minority test (`0.8922` → `0.9267`) and `Web Attack - Brute Force` recall (`78.57%` → `85.03%`), at a modest `BENIGN` FPR increase (`0.054%` → `0.131%`).
- `Web Attack - XSS` remains weak (`F1 = 0.3945`) because XSS and Web Brute Force share nearly identical flow-level statistics without HTTP payload inspection. `Sql Injection` (`4`), `Infiltration` (`7`), and `Heartbleed` (`2`) remain statistically under-powered due to tiny real sample counts in CICIDS2017.

---

## Task 5: Production Integration Recommendation

**Decision: Do NOT integrate the experimental unknown-attack `UNCERTAIN` gate into `backend/orchestrator/workflow.py` or `backend/agents/detection_agent.py`.**

1. **Why not `IsolationForest` / `PCA`:** Zero practical unknown-attack gain (`0.12%`–`0.13%` recall on unseen Tuesday Patator vs. `0.12%` baseline) while inflating `BENIGN` false positives by `1.5×`–`36×`.
2. **Why not `conf_1pct` / `conf_2pct`:** Even at `conf_2pct` (`0.991485`), flagging low-confidence `BENIGN` predictions as `UNCERTAIN` only catches `20.06%` of unseen Patator flows while generating `15,433` false `BENIGN` alerts on Tuesday (`3.57%` FPR) and `9,765` on Monday (`1.84%` FPR).
3. **Production recommendation:** Keep `active_model.joblib` and the existing six-agent LangGraph routing unchanged, and continue relying on **IDS/telemetry evidence (`label_provenance="ids_alert"` from Suricata/Wazuh)** to catch novel or payload-level attacks (such as brute-force Patator, XSS, and SQLi) that 77-feature flow statistics cannot reliably separate from `BENIGN` traffic.
