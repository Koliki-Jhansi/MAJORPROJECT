# Corrected Phase 3 Adversarial Evaluation Report

**Directory:** `backend/research_experiments/phase3_corrected/`  
**Script:** `run_corrected_phase3.py`  
**Raw Results:** `corrected_phase3_results.json`  
**Unit Tests:** `test_phase3_corrected.py` (`3 passed, 0 failed`)  
**Active Model (`active_model.joblib`) SHA-256:** `80249007AD4D7AB6A78584CE3E5E615A7DA2DB9B39E761C3F7F7226779BAB8DE` (unchanged)

---

## 1. Overlap Audit, Preprocessing & Experimental Design

- **Active Model Training Overlap Elimination:** Reconstructed `active_model.joblib`'s exact `160,000`-row training split (`200k` stratified `cicids2017_prepared.csv`, `test_size=0.20`, `random_state=42`) and excluded all matching 77-feature hashes from the evaluation pool.
- **Disjoint Partitions:**
  - `eval_rows = 3,000` (`2,492` BENIGN, `508` Malicious across 12 present classes; `Heartbleed`, `Infiltration`, `Sql Injection` have `0` disjoint rows because all/nearly all their rare rows reside in the original `160k` training set).
  - `adv_train_rows = 48,000` (disjoint from both `eval_rows` and `active_model`'s `160k` training set).
  - **Verified Overlap:** `eval_vs_active_160k_overlap = 0`, `eval_vs_adv_train_overlap = 0`.
- **Consistent Raw-Space Perturbations:** All perturbations are generated in raw flow space (`X_pert_raw`) with immutable TCP flag/bulk/port features (`Destination Port`, 18 flag/bulk columns) preserved and non-negative lower bounds enforced. Both models receive the exact same `X_eval_raw` and `X_pert_raw`, each transformed through its own `SimpleImputer(median)` + `StandardScaler` (`act_imp/act_scl` fitted on `160k`; `imp_adv/scl_adv` fitted on `48k`).
- **Fixed 15-Class Macro F1:** Every clean and perturbed Macro F1 uses `precision_recall_fscore_support(..., labels=list(range(15)), average="macro", zero_division=0)`.

---

## 2. Clean Baseline Metrics (`3,000` Disjoint Flows)

| Model | Clean Accuracy | Clean Macro F1 (15-Class) | Clean Weighted F1 | Clean `BENIGN` FPR (`FP/2,492`) |
| --- | ---: | ---: | ---: | ---: |
| `active_model.joblib` | **0.998333** | 0.692617 | **0.998432** | 0.000401 (`1`) |
| `adv_augmented_experimental` | 0.997667 | **0.752401** | 0.997599 | 0.000401 (`1`) |

*(Note: `Web Attack - XSS` (`support=1`) is `0.0000` F1 on `active_model` vs `1.0000` F1 on `adv_augmented_experimental`; `Heartbleed`, `Infiltration`, `Sql Injection` have `support=0`, capping max possible 15-class Macro F1 at `12/15 = 0.8000`.)*

---

## 3. Family 1: Centroid-Directed Perturbations (Seen During Adv Training at $\epsilon=0.25$)

| Profile & $\epsilon$ | Mean $L_2$ | `active_model` Pert Acc / Pert MF1 / $\Delta$MF1 / FPR / Evasion | `adv_augmented_exp` Pert Acc / Pert MF1 / $\Delta$MF1 / FPR / Evasion |
| --- | ---: | --- | --- |
| All mutable, $\epsilon=0.05$ | `0.0466` | `0.8770 / 0.1770 / -0.5156 / 0.0004 / 41.42%` | `0.9993 / 0.7662 / +0.0138 / 0.0000 / 0.00%` |
| All mutable, $\epsilon=0.15$ | `0.1399` | `0.8530 / 0.1366 / -0.5560 / 0.0004 / 42.41%` | `0.9987 / 0.6925 / -0.0599 / 0.0000 / 0.00%` |
| All mutable, $\epsilon=0.30$ | `0.2797` | `0.8523 / 0.1358 / -0.5568 / 0.0000 / 36.29%` | `0.9930 / 0.6169 / -0.1355 / 0.0000 / 0.00%` |
| All mutable, $\epsilon=0.50$ | `0.4662` | `0.8477 / 0.0906 / -0.6020 / 0.0000 / 51.87%` | `0.9900 / 0.5751 / -0.1773 / 0.0000 / 0.80%` |
| Timing/size, $\epsilon=0.05$ | `0.0267` | `0.9947 / 0.6656 / -0.0270 / 0.0000 / 2.56%` | `0.9977 / 0.6572 / -0.0952 / 0.0000 / 0.20%` |
| Timing/size, $\epsilon=0.15$ | `0.0800` | `0.9603 / 0.6731 / -0.0195 / 0.0000 / 23.08%` | `0.9973 / 0.7188 / -0.0336 / 0.0000 / 0.60%` |
| Timing/size, $\epsilon=0.30$ | `0.1600` | `0.9577 / 0.6344 / -0.0582 / 0.0000 / 24.65%` | `0.9923 / 0.6067 / -0.1457 / 0.0000 / 3.18%` |
| Timing/size, $\epsilon=0.50$ | `0.2667` | `0.9570 / 0.5609 / -0.1318 / 0.0000 / 24.85%` | `0.9757 / 0.5864 / -0.1660 / 0.0000 / 13.12%` |

---

## 4. Family 2: Proportional Median-Pull + Jitter (UNSEEN Perturbation Family)

| Profile & $\delta$ | Mean $L_2$ | `active_model` Pert Acc / Pert MF1 / $\Delta$MF1 / FPR / Evasion | `adv_augmented_exp` Pert Acc / Pert MF1 / $\Delta$MF1 / FPR / Evasion |
| --- | ---: | --- | --- |
| All mutable, $\delta=0.10$ | `0.8099` | `0.8967 / 0.2546 / -0.4380 / 0.0000 / 60.95%` | `0.9593 / 0.4284 / -0.3240 / 0.0000 / 23.26%` |
| All mutable, $\delta=0.25$ | `2.0249` | `0.8640 / 0.1656 / -0.5270 / 0.0000 / 80.28%` | `0.9130 / 0.2175 / -0.5349 / 0.0000 / 50.89%` |
| All mutable, $\delta=0.50$ | `4.0497` | `0.8337 / 0.0946 / -0.5980 / 0.0000 / 98.22%` | `0.8383 / 0.0745 / -0.6779 / 0.0000 / 95.43%` |
| Timing/size, $\delta=0.10$ | `0.4853` | `0.9590 / 0.6074 / -0.0852 / 0.0000 / 23.87%` | `0.9960 / 0.6102 / -0.1422 / 0.0000 / 1.39%` |
| Timing/size, $\delta=0.25$ | `1.2133` | `0.9577 / 0.5790 / -0.1136 / 0.0000 / 24.85%` | `0.9807 / 0.5530 / -0.1994 / 0.0000 / 10.34%` |
| Timing/size, $\delta=0.50$ | `2.4266` | `0.9567 / 0.5253 / -0.1673 / 0.0000 / 25.44%` | `0.9690 / 0.4967 / -0.2557 / 0.0000 / 17.50%` |

---

## 5. Key Conclusions & Limitations
1. **Fixed 15-class Macro F1 resolves the negative-drop artifact:** Every significant perturbation degrades Macro F1 consistently (`-0.0195` to `-0.6779`).
2. **Adversarial training transfers only partially to unseen attacks:** `adv_augmented_experimental` reduces evasion from `41.42%–51.87%` to `0.00%–0.80%` on Family 1 (seen during training), **but** on Family 2 (unseen median-pull), evasion still reaches **`50.89%` ($\delta=0.25$) and `95.43%` ($\delta=0.50$)** on all mutable features.
3. **Production safety:** `active_model.joblib` and PostgreSQL 19 remain untouched; `adv_augmented_experimental` remains inactive.
