# Controlled XGBoost Overfitting-Reduction Experiment Report

**Script:** `research/evaluation/overfitting_study/run_overfitting_experiment.py`  
**Raw Results:** `research/evaluation/overfitting_study/overfitting_experiment_results.json`  
**Production Impact:** None — `backend/trained_models/active_model.joblib` (SHA-256 `80249007AD4D7AB6A78584CE3E5E615A7DA2DB9B39E761C3F7F7226779BAB8DE`), experimental models, and PostgreSQL 19 records were **not** modified.

---

## 1. Duplicate-Aware Split & Leakage Controls

- **Source:** 200,000-row stratified sample from `cicids2017_prepared.csv` (77 features, 15 classes, no oversampling or class-weight inflation).
- **Duplicate & Label Audit:** Removed `134` exact 77-feature duplicates; identified `3` conflicting raw feature groups (identical 77 features with different labels).
- **Leakage-Free Partitioning:** `127,913` train / `31,979` validation (used strictly for early stopping) / `39,974` untouched test. `SimpleImputer(median)` and `StandardScaler` were fitted strictly on `train`.
- **Scaled Overlap Audit:** `train_val_overlap = 1`, `train_test_overlap = 3`, `val_test_overlap = 0`.

---

## 2. Candidate Hyperparameters

| Model | `n_est` (Best Iter) | `max_depth` | `lr` | `min_child_wt` | `subsample` | `colsample` | `gamma` | `reg_alpha` | `reg_lambda` |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `active_model` (frozen prod) | 150 (N/A) | 8 | 0.10 | 1 | 1.00 | 1.00 | 0.0 | 0.0 | 1.0 |
| `baseline_unreg` | 250 (122) | 8 | 0.10 | 1 | 1.00 | 1.00 | 0.0 | 0.0 | 1.0 |
| `cand_1_mild_reg` | 300 (282) | 6 | 0.08 | 3 | 0.85 | 0.85 | 0.1 | 0.1 | 2.0 |
| `cand_2_mod_reg` | 300 (299) | 5 | 0.07 | 5 | 0.80 | 0.80 | 0.2 | 0.5 | 3.0 |
| `cand_3_strong_reg` | 350 (349) | 4 | 0.05 | 10 | 0.75 | 0.75 | 0.5 | 1.0 | 5.0 |

---

## 3. Identical Validation & Untouched Holdout Test Comparison (`39,974` rows)

*(Note: `active_model` was originally trained on an 80% split of the 200k sample without a separate validation holdout, so its `0.9993` test score reflects overlap with its original training rows; `baseline_unreg` is the fair, same-split baseline.)*

| Model | Train Acc | Val Acc | Train–Val Gap | Test Acc | Macro P | Macro R | Macro F1 | Weighted F1 | `BENIGN` FPR (FP / 33,208) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `active_model` | 0.999359 | 0.999375 | -0.000016 | 0.999300 | 0.989105 | 0.996459 | 0.992539 | 0.999302 | 0.000572 (19) |
| `baseline_unreg` | 0.999586 | 0.998468 | 0.001118 | 0.998349 | 0.915570 | 0.840701 | 0.861385 | 0.998321 | 0.000783 (26) |
| `cand_1_mild_reg` | 0.999453 | 0.998311 | 0.001141 | **0.998574** | 0.920830 | **0.890305** | **0.903517** | **0.998559** | 0.000693 (23) |
| `cand_2_mod_reg` | 0.999046 | 0.998343 | 0.000704 | 0.998374 | **0.937839** | 0.846589 | 0.873257 | 0.998303 | 0.000693 (23) |
| `cand_3_strong_reg` | 0.998397 | 0.998218 | **0.000180** | 0.997974 | 0.786940 | 0.735310 | 0.754316 | 0.997805 | **0.000662 (22)** |

### Minority-Class Test F1 (`support` in parentheses)

| Class (Support) | `baseline_unreg` | `cand_1_mild_reg` | `cand_2_mod_reg` | `cand_3_strong_reg` |
| --- | ---: | ---: | ---: | ---: |
| `Web Attack - XSS` (10) | 0.2857 | **0.4762** | 0.3750 | 0.1429 |
| `Web Attack - Sql Injection` (4) | 0.4000 | **0.7500** | 0.4000 | 0.0000 |
| `Web Attack - Brute Force` (23) | 0.6818 | 0.7442 | **0.7917** | 0.7200 |
| `Infiltration` (7) | 0.8333 | 0.8333 | 0.8333 | 0.8333 |
| `Heartbleed` (2) | 1.0000 | 1.0000 | 1.0000 | 0.0000 |
| `Bot` (31) | 0.7541 | **0.7797** | 0.7500 | 0.7451 |

---

## 4. Capture-Day Generalization (All 8 `MachineLearningCVE` CSVs, 2.83M Flows)

| Capture Day (Rows) | `active_model` Acc / FPR | `baseline_unreg` Acc / FPR | `cand_1_mild_reg` Acc / FPR | `cand_2_mod_reg` Acc / FPR | `cand_3_strong_reg` Acc / FPR |
| --- | --- | --- | --- | --- | --- |
| Monday (529,918) | 0.999770 / 0.000230 | 0.999794 / 0.000206 | 0.999802 / 0.000198 | 0.999815 / 0.000185 | 0.999836 / 0.000164 |
| Tuesday (445,909) | 0.999448 / 0.000148 | 0.999722 / 0.000148 | 0.999780 / 0.000150 | 0.999688 / 0.000160 | 0.993218 / 0.000190 |
| Wednesday (692,703) | 0.996851 / 0.000223 | 0.996502 / 0.000207 | 0.996378 / 0.000211 | 0.996362 / 0.000236 | 0.998302 / 0.000261 |
| Thursday AM WebAttacks (170,366) | 0.995474 / 0.000238 | 0.995257 / 0.000250 | 0.995199 / 0.000279 | 0.995005 / 0.000238 | 0.994166 / 0.000178 |
| Thursday PM Infiltration (288,602) | 0.996289 / 0.003708 | 0.996338 / 0.003646 | 0.996393 / 0.003590 | 0.996376 / 0.003597 | 0.996338 / 0.003632 |
| Friday AM Bot (191,033) | 0.997388 / 0.000259 | 0.997451 / 0.000243 | 0.997346 / 0.000233 | 0.997027 / 0.000227 | 0.995598 / 0.000164 |
| Friday PM PortScan (286,467) | 0.999148 / 0.001200 | 0.998834 / 0.001623 | 0.998820 / 0.001568 | 0.998698 / 0.001317 | 0.998803 / 0.000157 |
| Friday PM DDoS (225,745) | 0.999336 / 0.000461 | 0.999305 / 0.000696 | 0.999327 / 0.000645 | 0.999207 / 0.000563 | 0.999070 / 0.000113 |

On Thursday Morning Web Attacks (`652` XSS, `21` Sql Injection, `1,507` Brute Force):
- `cand_1_mild_reg` achieved `XSS` F1 = `0.3775` (vs. `0.3612` `baseline_unreg`), `Sql Injection` F1 = `0.5352` (`0.5763` baseline), and `Brute Force` F1 = `0.7628` (`0.7671` baseline).
- `cand_3_strong_reg` collapsed to `0.0000` F1 on `Sql Injection` and `0.1669` on `XSS`.

---

## 5. Diagnosis: Overfitting vs. Dataset Shift vs. Class Imbalance

Strict unseen-day diagnostic (trained strictly on `Wed + Thu + Fri`, tested on 100% unseen `Monday` and `Tuesday`):

| Model | Known Train–Val Gap | Unseen Monday `BENIGN` FPR | Unseen Tuesday `BENIGN` FPR | Unseen Tuesday Binary Patator Recall (`13,835` attacks) |
| --- | ---: | ---: | ---: | ---: |
| `baseline_unreg` | 0.001313 | 0.000277 (147 / 529,918) | 0.002557 (1,105 / 432,074) | 0.003975 (55 / 13,835) |
| `cand_2_mod_reg` | 0.000750 | 0.000291 (154 / 529,918) | 0.002641 (1,141 / 432,074) | 0.001301 (18 / 13,835) |

**Key Finding:** Strong regularization shrinks the in-distribution train–validation gap (from `0.001313` to `0.000750`, and from `0.001118` to `0.000180` on the 200k split), **but it does not fix unseen-day generalization** (Tuesday unseen Patator recall actually drops from `0.3975%` to `0.1301%`). Poor unseen-day performance is driven primarily by **closed-set dataset shift (absent attack families)**, **class imbalance**, and **feature-space overlap / label ambiguity** (e.g., `3` conflicting raw 77-feature groups and overlapping HTTP flow stats between XSS and Brute Force), not tree overfitting.

---

## 6. Recommendation

- **Production Model:** Keep `active_model.joblib` unchanged.
- **Rejected Candidates:** Reject `cand_3_strong_reg` (severe underfitting of `Sql Injection`, `Heartbleed`, and `XSS`) and `cand_2_mod_reg` (lower Web Attack F1 than `cand_1_mild_reg`).
- **Candidate for Further Offline Testing:** **`cand_1_mild_reg`** (`max_depth=6, learning_rate=0.08, min_child_weight=3, subsample=0.85, colsample_bytree=0.85, gamma=0.1, reg_alpha=0.1, reg_lambda=2.0`) is the only candidate safe to consider for further offline evaluation, as it improves untouched test Macro F1 (`0.8614` → `0.9035`) and reduces `BENIGN` FPR (`0.000783` → `0.000693`) without collapsing minority classes.
