# Final Independent Audit — Corrected Phase 3 Adversarial Evaluation

**Audited Artifacts:**
- `backend/research_experiments/phase3_corrected/run_corrected_phase3.py`
- `backend/research_experiments/phase3_corrected/corrected_phase3_results.json`
- `backend/research_experiments/phase3_corrected/CORRECTED_PHASE3_REPORT.md`
- `backend/research_experiments/phase3_corrected/test_phase3_corrected.py` (`3 passed, 0 failed`)

**Production Integrity:** `active_model.joblib` SHA-256 verified unchanged (`80249007AD4D7AB6A78584CE3E5E615A7DA2DB9B39E761C3F7F7226779BAB8DE`). Production code, configuration, PostgreSQL 19 records, and prior experiment files remain untouched.

---

## 1. Verification of 10 Audit Criteria

1. **Reconstructed `active_model` Training Hashes & Zero-Overlap Checks:** Verified. `run_corrected_phase3.py` reconstructs `active_model.joblib`'s exact `160,000`-row training split (`load_csv_datasets_stratified(..., max_rows=200000)` + `train_test_split(..., test_size=0.20, random_state=42)`) and hashes all 77 `float32` features (`NaN -> -999999.0`), excluding every matching hash from the evaluation pool (`eval_vs_active_160k_overlap = 0`). *(Limitation: hash matching checks exact 77-feature vectors; near-duplicates differing by floating-point noise are not excluded.)*
2. **Disjoint `3,000` Eval vs `48,000` Adv-Train Rows:** Verified. After excluding `active_model` training hashes from the deduplicated pool, `X_non_act` is split via `train_test_split(..., random_state=42)` into `X_rem` (from which `48,000` `X_tr_adv` rows are sampled) and `3,000` `X_eval_raw` rows (`eval_vs_adv_train_overlap = 0`).
3. **Identical Raw Flows & Separate Preprocessing Pipelines:** Verified. Both models receive the identical `X_eval_raw` and `X_pert_raw` pandas DataFrames. Each model applies its own `SimpleImputer(strategy="median")` + `StandardScaler` (`act_imp`/`act_scl` fitted on `160k` for `active_model`; `imp_adv`/`scl_adv` fitted on `48k` for `adv_augmented_experimental`).
4. **Clean Accuracy, 15-Class Macro F1, Weighted F1 & `BENIGN` FPR:** Verified directly from `corrected_phase3_results.json`:
   - `active_model`: Accuracy `0.998333`, Macro F1 (15-class) `0.692617`, Weighted F1 `0.998432`, `BENIGN` FPR `0.000401` (`1/2,492`).
   - `adv_augmented_experimental`: Accuracy `0.997667`, Macro F1 (15-class) `0.752401`, Weighted F1 `0.997599`, `BENIGN` FPR `0.000401` (`1/2,492`).
5. **15-Class Macro-F1 & All 28 Deltas Verified:** Verified programmatically across all 28 model-perturbation rows (`8` Family 1 + `6` Family 2 × `2` models): `abs_macro_f1_change = perturbed_macro_f1 - clean_macro_f1` is exact within `1e-6`, with fixed `labels=list(range(15))` (`zero_division=0`).
6. **Evasion-Rate Formula & Verification:**
   $$\text{Evasion Rate} = \frac{\sum_{i} \mathbb{I}(y_i \neq \text{BENIGN} \land \hat{y}_{\text{clean},i} \neq \text{BENIGN} \land \hat{y}_{\text{pert},i} = \text{BENIGN})}{\sum_{i} \mathbb{I}(y_i \neq \text{BENIGN} \land \hat{y}_{\text{clean},i} \neq \text{BENIGN})}$$
   Denominator is `507` for `active_model` and `503` for `adv_augmented_experimental`. All 28/28 evasion rates verified exact.
7. **Independence of Family 2 (`proportional_median_pull_unseen`):** Verified. `adv_augmented_experimental` was trained solely on `X_tr_adv_sc` + `perturb_centroid_raw(..., eps=0.25)`. Family 2 (`perturb_proportional_median_pull_raw`) uses convex pull toward opposite-class raw medians with per-feature uniform jitter `[0.85, 1.15]` (`seed=42`), which was never used during training.
8. **Per-Class Support, Precision, Recall, F1 (Rare Classes):** Verified. In the `3,000`-row disjoint evaluation set, `Heartbleed`, `Infiltration`, and `Web Attack - Sql Injection` have `support = 0` (all/nearly all of their rare rows were in `active_model`'s `160k` training split), `Web Attack - XSS` has `support = 1` (`0.0000` F1 on `active_model`, `1.0000` on `adv_augmented_experimental`), and `Web Attack - Brute Force` has `support = 2` (`0.4000` F1 vs `0.5000` F1). Because 3 classes have `support = 0`, the maximum possible 15-class Macro F1 on this disjoint set is `12/15 = 0.8000`.
9. **Perturbation Constraints:** Verified in `run_corrected_phase3.py` and `test_phase3_corrected.py`: `Destination Port` and all 18 flag/bulk columns (`IMMUTABLE_OR_FLAG_FEATURES`) retain exact original values, and all perturbed raw values are clamped $\ge \text{raw\_mins} \ge 0.0$.
10. **Production Model SHA-256:** Verified unchanged (`80249007AD4D7AB6A78584CE3E5E615A7DA2DB9B39E761C3F7F7226779BAB8DE`).

---

## 2. Complete Per-Epsilon Comparison Tables

### Family 1: Centroid-Directed (Seen During Adv Training at $\epsilon=0.25$)

| Profile | $\epsilon$ | Mean $L_2$ | `active_model` (Acc / MF1 / $\Delta$MF1 / FPR / Evasion) | `adv_augmented_exp` (Acc / MF1 / $\Delta$MF1 / FPR / Evasion) |
| --- | ---: | ---: | --- | --- |
| All mutable | `0.05` | `0.0466` | `0.8770 / 0.1770 / -0.5156 / 0.0004 / 41.42%` | `0.9993 / 0.7662 / +0.0138 / 0.0000 / 0.00%` |
| All mutable | `0.15` | `0.1399` | `0.8530 / 0.1366 / -0.5560 / 0.0004 / 42.41%` | `0.9987 / 0.6925 / -0.0599 / 0.0000 / 0.00%` |
| All mutable | `0.30` | `0.2797` | `0.8523 / 0.1358 / -0.5568 / 0.0000 / 36.29%` | `0.9930 / 0.6169 / -0.1355 / 0.0000 / 0.00%` |
| All mutable | `0.50` | `0.4662` | `0.8477 / 0.0906 / -0.6020 / 0.0000 / 51.87%` | `0.9900 / 0.5751 / -0.1773 / 0.0000 / 0.80%` |
| Timing/size | `0.05` | `0.0267` | `0.9947 / 0.6656 / -0.0270 / 0.0000 / 2.56%` | `0.9977 / 0.6572 / -0.0952 / 0.0000 / 0.20%` |
| Timing/size | `0.15` | `0.0800` | `0.9603 / 0.6731 / -0.0195 / 0.0000 / 23.08%` | `0.9973 / 0.7188 / -0.0336 / 0.0000 / 0.60%` |
| Timing/size | `0.30` | `0.1600` | `0.9577 / 0.6344 / -0.0582 / 0.0000 / 24.65%` | `0.9923 / 0.6067 / -0.1457 / 0.0000 / 3.18%` |
| Timing/size | `0.50` | `0.2667` | `0.9570 / 0.5609 / -0.1318 / 0.0000 / 24.85%` | `0.9757 / 0.5864 / -0.1660 / 0.0000 / 13.12%` |

### Family 2: Proportional Median-Pull + Jitter (Unseen During Adv Training)

| Profile | $\delta$ | Mean $L_2$ | `active_model` (Acc / MF1 / $\Delta$MF1 / FPR / Evasion) | `adv_augmented_exp` (Acc / MF1 / $\Delta$MF1 / FPR / Evasion) |
| --- | ---: | ---: | --- | --- |
| All mutable | `0.10` | `0.8099` | `0.8967 / 0.2546 / -0.4380 / 0.0000 / 60.95%` | `0.9593 / 0.4284 / -0.3240 / 0.0000 / 23.26%` |
| All mutable | `0.25` | `2.0249` | `0.8640 / 0.1656 / -0.5270 / 0.0000 / 80.28%` | `0.9130 / 0.2175 / -0.5349 / 0.0000 / 50.89%` |
| All mutable | `0.50` | `4.0497` | `0.8337 / 0.0946 / -0.5980 / 0.0000 / 98.22%` | `0.8383 / 0.0745 / -0.6779 / 0.0000 / 95.43%` |
| Timing/size | `0.10` | `0.4853` | `0.9590 / 0.6074 / -0.0852 / 0.0000 / 23.87%` | `0.9960 / 0.6102 / -0.1422 / 0.0000 / 1.39%` |
| Timing/size | `0.25` | `1.2133` | `0.9577 / 0.5790 / -0.1136 / 0.0000 / 24.85%` | `0.9807 / 0.5530 / -0.1994 / 0.0000 / 10.34%` |
| Timing/size | `0.50` | `2.4266` | `0.9567 / 0.5253 / -0.1673 / 0.0000 / 25.44%` | `0.9690 / 0.4967 / -0.2557 / 0.0000 / 17.50%` |

---

## 3. Reproducibility Limitations & IEEE Paper Guidance

### Reproducibility Limitations
1. `Heartbleed`, `Infiltration`, and `Web Attack - Sql Injection` have `support = 0` in the `3,000`-row disjoint set because their few real samples reside in `active_model`'s `160k` training split; `Web Attack - XSS` (`support = 1`) and `Brute Force` (`support = 2`) have minimal statistical power.
2. Single random seed (`random_state=42`) was used for the corrected Phase 3 split and jitter.
3. Perturbations are offline feature-space manipulations constrained to non-negative lower bounds and immutable flag/port fields, rather than live packet-level replay through CICFlowMeter.

### Exact Conclusions Suitable for an IEEE Paper
- On a disjoint `3,000`-flow CICIDS2017 holdout evaluated with fixed 15-class Macro F1, `active_model.joblib` suffers `41.42%`–`51.87%` evasion under validity-constrained centroid-directed perturbations ($\epsilon=0.05$–$0.50$) and `60.95%`–`98.22%` evasion under unseen proportional median-pull perturbations ($\delta=0.10$–$0.50$).
- Offline adversarial augmentation reduces evasion to `0.00%`–`0.80%` on the seen centroid-directed family, **but** evasion still reaches `50.89%` ($\delta=0.25$) and `95.43%` ($\delta=0.50$) on the unseen proportional family, demonstrating partial rather than universal adversarial robustness.

### Claims That Cannot Be Supported
- Do **not** claim `adv_augmented_experimental` is robust against adaptive white-box or packet-level evasion attacks.
- Do **not** claim statistical significance for `Web Attack - XSS` (`support=1`), `Brute Force` (`support=2`), or the three `support=0` rare classes in this `3,000`-row disjoint split.
- Do **not** claim any production model or runtime defense was updated.
