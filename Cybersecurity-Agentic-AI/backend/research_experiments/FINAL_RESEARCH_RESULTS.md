# Final Research Results — IEEE Conference Paper Evidence Source

**System:** Agentic AI-Based Autonomous Cybersecurity Monitoring and Incident Response System  
**Production Model (`active_model.joblib`) SHA-256:** `80249007AD4D7AB6A78584CE3E5E615A7DA2DB9B39E761C3F7F7226779BAB8DE` (frozen, read-only)  
**Host Environment:** Windows, 8 GB RAM (`numpy 2.5.2`, `pandas 3.0.5`, `scikit-learn 1.9.0`, `xgboost 3.4.1`, `matplotlib 3.11.2`, `psutil 7.2.2`)  
**Safety & Governance:** `RESPONSE_SIMULATION_MODE=True`, `is_actual_containment=False`; all experimental models remain inactive; PostgreSQL 19 production records untouched.

---

## 1. Executed vs. Skipped Experiments Summary

| Phase | Experiment | Status | Dataset / Split | Key Finding |
| --- | --- | --- | --- | --- |
| **Phase 1A** | Baseline vs. SMOTE (5 seeds: `42, 101, 202, 303, 404`) | **Executed** | `100k` dedup CICIDS2017 (`64/16/20` split) | SMOTE Macro F1 `0.9002 ± 0.0225` vs. Baseline `0.8867 ± 0.0198`; `BENIGN` FPR `0.000988` vs. `0.000807` |
| **Phase 1B** | CTGAN Synthetic Augmentation | **Skipped** | N/A | `ctgan`, `sdv`, `torch` not installed; 8 GB RAM limit |
| **Phase 2A** | CICIDS2017 Cross-Capture-Day Binary Transfer | **Executed** | `Wed`, `Thu`, `Fri` (`15,000` test rows/day) | Within-day accuracy `0.9991–0.9995`; cross-day attack recall drops to `0.11%–28.85%` |
| **Phase 2B** | UNSW-NB15 & TON_IoT Evaluation | **Skipped** | N/A | Datasets absent locally; >65% of 77 CICFlowMeter features missing |
| **Phase 3 (Corrected)** | Adversarial Robustness (Family 1 Seen + Family 2 Unseen) | **Executed** | `3,000` disjoint flows (`0` overlap w/ `160k` & `48k`) | `active_model` evasion `41.42%–51.87%` (F1) & `60.95%–98.22%` (F2); `adv_aug_exp` `0.00%–0.80%` (F1) vs. `23.26%–95.43%` (F2) |
| **Phase 4** | Native TreeSHAP Explainability & Validation | **Executed** | `600` stratified flows on `active_model.joblib` | `0.794 s` compute; `6.45×–38.29×` ablation faithfulness; `0.9856–0.9905` Spearman stability |

---

## 2. Phase 1: Generative Data Augmentation (Baseline vs. SMOTE, 5 Seeds)

### Experimental Setup
- **Split:** Duplicate-aware `100,000`-row stratified sample from `cicids2017_prepared.csv`, split `64%` train / `16%` validation (early stopping only) / `20%` untouched test across seeds `[42, 101, 202, 303, 404]`.
- **Leakage Control:** `SimpleImputer(median)`, `StandardScaler`, and `NearestNeighbors` SMOTE (`k <= 5`, capped at `250` training rows/class) fitted **strictly on training data** (`+1,353` finite synthetic rows/seed; `0` synthetic rows in validation or test).

### Table I: 5-Seed Aggregate Performance (Mean ± Std, `ddof=0`)

| Metric | Baseline (Unaugmented) | SMOTE (Train-Only) |
| --- | ---: | ---: |
| Accuracy | `0.998129 ± 0.000218` | `0.998139 ± 0.000301` |
| Macro Precision | `0.908186 ± 0.023567` | `0.904909 ± 0.016419` |
| Macro Recall | `0.873936 ± 0.019696` | **`0.903058 ± 0.026841`** |
| Macro F1 | `0.886679 ± 0.019826` | **`0.900232 ± 0.022530`** |
| Weighted F1 | `0.998056 ± 0.000212` | `0.998136 ± 0.000319` |
| `BENIGN` FPR | **`0.000807 ± 0.000155`** | `0.000988 ± 0.000181` |
| Avg Train Time / Peak RSS | `88.89 s` / `209.95 MiB` | `85.69 s` / `226.66 MiB` |

### Table II: Minority-Class 5-Seed F1 & Recall (Mean ± Std)

| Attack Class (Test Support) | Baseline F1 / Recall | SMOTE F1 / Recall | Synth Mean NN $L_2$ (Seed 42) |
| --- | --- | --- | ---: |
| `Web Attack - Brute Force` (`12`) | `0.6094 ± 0.1634` / `0.5833 ± 0.2108` | `0.6027 ± 0.1312` / `0.5500 ± 0.1716` | `0.1035` |
| `Web Attack - XSS` (`5`) | `0.2627 ± 0.1468` / `0.2400 ± 0.1497` | **`0.4216 ± 0.1264` / `0.4800 ± 0.1600`** | `0.2449` |
| `Web Attack - Sql Injection` (`4`) | `0.8778 ± 0.1119` / `0.9000 ± 0.1225` | `0.8148 ± 0.1117` / `0.8500 ± 0.1225` | `0.2639` |
| `Infiltration` (`7`) | `0.9026 ± 0.0631` / `0.8286 ± 0.1069` | **`0.9539 ± 0.0377` / `0.9143 ± 0.0700`** | `7.7431` |
| `Bot` (`15`) | `0.7180 ± 0.0769` / `0.6400 ± 0.1163` | **`0.7775 ± 0.0624` / `0.8400 ± 0.0800`** | `0.3525` |
| `Heartbleed` (`2`) | `1.0000 ± 0.0000` / `1.0000 ± 0.0000` | `1.0000 ± 0.0000` / `1.0000 ± 0.0000` | `0.8860` |

**SMOTE Trade-Offs & Limitations:** SMOTE improved Macro Recall (`+0.0291`) and Macro F1 (`+0.0136`), with notable gains on `XSS`, `Infiltration`, and `Bot`, at the cost of a `+22.4%` relative increase in `BENIGN` FPR (`0.000807` $\rightarrow$ `0.000988`). Small test supports (`2`–`15` rows) yield high cross-seed variance, so minority gains are directional rather than definitive.

---

## 3. Phase 2: Cross-Dataset Compatibility & CICIDS2017 Cross-Day Transfer

- **Schema Compatibility Audit:** Mapping CICIDS2017 (77 CICFlowMeter features) to UNSW-NB15 (49 Argus/Bro features) or TON_IoT (44+ Zeek features) leaves >65% of CICFlowMeter timing, TCP-flag, bulk, and window features unavailable. Neither UNSW-NB15 nor TON_IoT is present locally, so no external cross-dataset scores are reported.
- **CICIDS2017 Cross-Day Binary Transfer Matrix (`15,000` disjoint test rows/day, runtime `62.11 s`):**

### Table III: Cross-Capture-Day Binary Transfer (Accuracy / Macro F1 / Attack Recall / `BENIGN` FPR)

| Train Day \ Test Day | `Wednesday_DoS` | `Thursday_Web_Infil` | `Friday_Bot_Port_DDoS` |
| --- | --- | --- | --- |
| `Wednesday_DoS` | `0.9991 / 0.9991 / 0.9998 / 0.0013` | `0.9942 / 0.5843 / 0.1059 / 0.0007` | `0.7065 / 0.6235 / 0.2885 / 0.0020` |
| `Thursday_Web_Infil` | `0.6373 / 0.3949 / 0.0060 / 0.0000` | `0.9995 / 0.9784 / 0.9176 / 0.0000` | `0.5893 / 0.3718 / 0.0011 / 0.0006` |
| `Friday_Bot_Port_DDoS` | `0.6356 / 0.3903 / 0.0018 / 0.0003` | `0.8799 / 0.4746 / 0.1412 / 0.1159` | `0.9991 / 0.9990 / 0.9987 / 0.0007` |

**Domain Shift Explanation:** Within-day binary classification exceeds `91.76%`–`99.98%` attack recall, whereas cross-day transfer collapses to `0.11%`–`28.85%` attack recall (with `11.59%` `BENIGN` FPR for `Friday -> Thursday`). Attack-family shift (e.g., volumetric DoS/DDoS vs. slow Web/Infiltration) and day-specific background traffic distributions prevent closed-set flow models from generalizing across unseen capture days.

---

## 4. Phase 3 (Corrected): Adversarial Robustness (`3,000` Disjoint Flows)

### Experimental Setup & Fairness
- **Zero-Overlap Verification:** Reconstructed `active_model.joblib`'s `160k` training hashes and excluded all matches (`eval_vs_active_160k_overlap = 0`, `eval_vs_adv_train_overlap = 0`, `adv_train_rows = 48,000`).
- **Constraints & Fixed Macro F1:** Perturbations are applied in raw flow space (`X_pert_raw`), preserving `Destination Port` and 18 flag/bulk columns and enforcing non-negative bounds. Each model applies its own `SimpleImputer` + `StandardScaler`. Macro F1 is pinned to `labels=list(range(15))` (`3` absent rare classes cap max 15-class Macro F1 at `0.8000`).
- **Clean Baselines:** `active_model.joblib`: Acc `0.998333`, 15-class MF1 `0.692617`, WF1 `0.998432`, `BENIGN` FPR `0.000401` (`1/2,492`). `adv_augmented_experimental` (inactive): Acc `0.997667`, 15-class MF1 `0.752401`, WF1 `0.997599`, `BENIGN` FPR `0.000401`.

### Table IV: Corrected Adversarial Evaluation (Perturbed Acc / Perturbed 15-Class MF1 / $\Delta$MF1 / Evasion Rate)

| Family & Profile | Strength | Mean $L_2$ | `active_model.joblib` (Prod, Read-Only) | `adv_augmented_experimental` (Inactive) |
| --- | ---: | ---: | --- | --- |
| **F1 (Seen): All mutable** | $\epsilon=0.05$ | `0.0466` | `0.8770 / 0.1770 / -0.5156 / 41.42%` | `0.9993 / 0.7662 / +0.0138 / 0.00%` |
| **F1 (Seen): All mutable** | $\epsilon=0.15$ | `0.1399` | `0.8530 / 0.1366 / -0.5560 / 42.41%` | `0.9987 / 0.6925 / -0.0599 / 0.00%` |
| **F1 (Seen): All mutable** | $\epsilon=0.30$ | `0.2797` | `0.8523 / 0.1358 / -0.5568 / 36.29%` | `0.9930 / 0.6169 / -0.1355 / 0.00%` |
| **F1 (Seen): All mutable** | $\epsilon=0.50$ | `0.4662` | `0.8477 / 0.0906 / -0.6020 / 51.87%` | `0.9900 / 0.5751 / -0.1773 / 0.80%` |
| **F1 (Seen): Timing/size** | $\epsilon=0.15$ | `0.0800` | `0.9603 / 0.6731 / -0.0195 / 23.08%` | `0.9973 / 0.7188 / -0.0336 / 0.60%` |
| **F1 (Seen): Timing/size** | $\epsilon=0.50$ | `0.2667` | `0.9570 / 0.5609 / -0.1318 / 24.85%` | `0.9757 / 0.5864 / -0.1660 / 13.12%` |
| **F2 (Unseen): All mutable** | $\delta=0.10$ | `0.8099` | `0.8967 / 0.2546 / -0.4380 / 60.95%` | `0.9593 / 0.4284 / -0.3240 / 23.26%` |
| **F2 (Unseen): All mutable** | $\delta=0.25$ | `2.0249` | `0.8640 / 0.1656 / -0.5270 / 80.28%` | `0.9130 / 0.2175 / -0.5349 / 50.89%` |
| **F2 (Unseen): All mutable** | $\delta=0.50$ | `4.0497` | `0.8337 / 0.0946 / -0.5980 / 98.22%` | `0.8383 / 0.0745 / -0.6779 / 95.43%` |
| **F2 (Unseen): Timing/size** | $\delta=0.10$ | `0.4853` | `0.9590 / 0.6074 / -0.0852 / 23.87%` | `0.9960 / 0.6102 / -0.1422 / 1.39%` |
| **F2 (Unseen): Timing/size** | $\delta=0.50$ | `2.4266` | `0.9567 / 0.5253 / -0.1673 / 25.44%` | `0.9690 / 0.4967 / -0.2557 / 17.50%` |

*(Perturbed `BENIGN` FPR remained `0.0000`–`0.0004` across all settings.)*  
**Interpretation:** Adversarial training on Family 1 (`eps=0.25`) reduces Family 1 evasion to `0.00%`–`0.80%`, **but** on Family 2 (unseen proportional median-pull + jitter), evasion still reaches `50.89%` ($\delta=0.25$) and `95.43%` ($\delta=0.50$) on all mutable features, proving **partial rather than universal** adversarial robustness.

---

## 5. Phase 4: Native TreeSHAP Explainability (`600` Stratified Flows)

- **Compute Overhead:** `0.794 s` for 15-class exact TreeSHAP (`pred_contribs=True`); `41.10 s` total including plots & ablation; peak RSS `267.0 MiB`.
- **Top 10 Global Features (`mean |SHAP|`):** `Init_Win_bytes_forward` (`1.0324`), `Destination Port` (`0.6758`), `Bwd Packet Length Std` (`0.6533`), `Init_Win_bytes_backward` (`0.6466`), `Average Packet Size` (`0.6339`), `Bwd Packet Length Mean` (`0.3858`), `Fwd Packet Length Max` (`0.3235`), `Flow IAT Min` (`0.2003`), `Total Length of Bwd Packets` (`0.1563`), `Total Length of Fwd Packets` (`0.1486`).
- **Faithfulness (Feature Deletion Probability Drop — SHAP vs. Random):**
  - Top-1: `0.046537` vs. `0.001215` (**38.294×**)
  - Top-3: `0.099866` vs. `0.012431` (**8.034×**)
  - Top-5: `0.164270` vs. `0.014693` (**11.180×**)
  - Top-10: `0.178363` vs. `0.027635` (**6.454×**)
- **Stability (Spearman Rank Correlation across 3 disjoint 200-flow subsamples):** `0.985646`, `0.990536`, `0.986382`.
- **Plots:** `plots/shap_global_importance.png`, `plots/shap_global_summary.png`, `plots/shap_local_explanations.png`. *(Note: TreeSHAP measures feature attribution to model log-odds, not causal root cause.)*

---

## 6. Consolidated Test Verification & Claims Boundary

- **Backend & Research Tests:** `163 passed, 0 failed` (`159` backend + `4` research unit tests), plus `3 passed, 0 failed` in `phase3_corrected/test_phase3_corrected.py`.
- **Frontend:** `26/26` unit tests passed; `vite build` succeeded in `6.14 s`.
- **Claims Explicitly Excluded:** No zero-day detection claims, no universal adversarial robustness claims, no external UNSW-NB15/TON_IoT generalization claims, and no real-world network containment claims.
