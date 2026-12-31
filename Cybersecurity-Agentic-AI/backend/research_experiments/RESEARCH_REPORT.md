# Consolidated Research Enhancement Report — Agentic AI Cybersecurity SOC

**Production Model (`active_model.joblib`) SHA-256 (Before & After):**  
`80249007AD4D7AB6A78584CE3E5E615A7DA2DB9B39E761C3F7F7226779BAB8DE` (unchanged)  
**Host Constraint:** 8 GB RAM Windows environment; PostgreSQL 19 production records untouched.

---

## Phase 0: Project & Environment Audit
- **Local Datasets:** CICIDS2017 (`cicids2017_prepared.csv`, `2,520,798` rows, 77 features, 15 classes; plus 8 `MachineLearningCVE/*.csv` files, `2,830,743` raw rows) is available. **UNSW-NB15** and **TON_IoT** are **not present locally** (no automatic downloads performed).
- **Dependencies:** `numpy 2.5.2`, `pandas 3.0.5`, `scikit-learn 1.9.0`, `xgboost 3.4.1`, `matplotlib 3.11.2`, `psutil 7.2.2`. `imblearn`, `ctgan`, `sdv`, `torch`, and `shap` are not installed.
  - **SMOTE** was implemented cleanly via `sklearn.neighbors.NearestNeighbors` on training data only.
  - **CTGAN** was skipped (optional per safety rules due to missing `ctgan`/`sdv`/`torch` and 8 GB RAM limits).
  - **SHAP** was executed using XGBoost's native C++ **TreeSHAP** (`Booster.predict(DMatrix, pred_contribs=True)`), producing exact Shapley values with zero extra dependencies.

---

## Phase 1: Generative Data Augmentation (5-Seed Mean ± Std)

Duplicate-aware `100k` stratified split (64% train / 16% val early stopping / 20% untouched test; preprocessing fitted strictly on `train`; SMOTE applied strictly to `train` for 6 minority classes up to `250` training rows each; `+1,353` finite synthetic rows per seed).

| Metric | Baseline (Mean ± Std) | SMOTE (Mean ± Std) |
| --- | ---: | ---: |
| Accuracy | `0.998129 ± 0.000218` | `0.998139 ± 0.000301` |
| Macro Precision | `0.908186 ± 0.023567` | `0.904909 ± 0.016419` |
| Macro Recall | `0.873936 ± 0.019696` | **`0.903058 ± 0.026841`** |
| Macro F1 | `0.886679 ± 0.019826` | **`0.900232 ± 0.022530`** |
| Weighted F1 | `0.998056 ± 0.000212` | `0.998136 ± 0.000319` |
| `BENIGN` FPR | **`0.000807 ± 0.000155`** | `0.000988 ± 0.000181` |
| Avg Train Time / Peak RSS | `88.89 s` / `209.95 MiB` | `85.69 s` / `226.66 MiB` |

### Selected Minority Classes (5-Seed F1 / Recall Mean ± Std)

| Class (Test Support) | Baseline F1 / Recall | SMOTE F1 / Recall | Mean Synth NN $L_2$ Dist (Seed 42) |
| --- | --- | --- | ---: |
| `Web Attack - Brute Force` (12) | `0.6094 ± 0.1634` / `0.5833` | `0.6027 ± 0.1312` / `0.5500` | `0.1035` |
| `Web Attack - XSS` (5) | `0.2627 ± 0.1468` / `0.2400` | **`0.4216 ± 0.1264` / `0.4800`** | `0.2449` |
| `Web Attack - Sql Injection` (4) | `0.8778 ± 0.1119` / `0.9000` | `0.8148 ± 0.1117` / `0.8500` | `0.2639` |
| `Infiltration` (7) | `0.9026 ± 0.0631` / `0.8286` | **`0.9539 ± 0.0377` / `0.9143`** | `7.7431` |
| `Bot` (15) | `0.7180 ± 0.0769` / `0.6400` | **`0.7775 ± 0.0624` / `0.8400`** | `0.3525` |
| `Heartbleed` (2) | `1.0000 ± 0.0000` / `1.0000` | `1.0000 ± 0.0000` / `1.0000` | `0.8860` |

**Note:** SMOTE improved `Macro F1` (`+0.0136`), `XSS` recall (`0.24` → `0.48`), `Infiltration` F1 (`0.9026` → `0.9539`), and `Bot` F1 (`0.7180` → `0.7775`), while slightly increasing `BENIGN` FPR (`0.000807` → `0.000988`). Low nearest-neighbor $L_2$ distances (`0.10`–`0.35` on Web Attacks/Bot) indicate synthetic points lie close to existing minority clusters. **CTGAN:** Not executed (missing dependencies / 8 GB RAM constraint).

---

## Phase 2: Cross-Dataset Generalization & Compatibility Audit
- **External Datasets:** `UNSW-NB15` and `TON_IoT` are **not available locally**; see [dataset_compatibility_report.md](dataset_compatibility_report.md) for the schema audit (>65% of CICFlowMeter-specific features absent in UNSW-NB15/TON_IoT). No external cross-dataset scores were fabricated.
- **CICIDS2017 Cross-Capture-Day Binary Transfer Matrix (`15,000` test rows per day, runtime `62.11 s`):**

| Train Day \ Test Day | `Wednesday_DoS` (Acc / Atk Rec / FPR) | `Thursday_Web_Infil` (Acc / Atk Rec / FPR) | `Friday_Bot_Port_DDoS` (Acc / Atk Rec / FPR) |
| --- | --- | --- | --- |
| `Wednesday_DoS` | `0.9991 / 0.9998 / 0.0013` | `0.9942 / 0.1059 / 0.0007` | `0.7065 / 0.2885 / 0.0020` |
| `Thursday_Web_Infil` | `0.6373 / 0.0060 / 0.0000` | `0.9995 / 0.9176 / 0.0000` | `0.5893 / 0.0011 / 0.0006` |
| `Friday_Bot_Port_DDoS` | `0.6356 / 0.0018 / 0.0003` | `0.8799 / 0.1412 / 0.1159` | `0.9991 / 0.9987 / 0.0007` |

Off-diagonal attack recall collapses (`0.11%`–`28.85%`), confirming severe cross-day domain shift when attack families differ across capture days.

---

## Phase 3: Offline Adversarial Robustness (`2,500` Test Flows, Runtime `103.33 s`)

Validity-constrained perturbations (immutable/flag/port features preserved, raw non-negative bounds enforced) on `active_model.joblib` vs. an offline adversarially augmented experimental model (`artifacts/adv_augmented_xgb_experimental.joblib`, **inactive**):

| Profile & $\epsilon$ | Mean $L_2$ | `active_model` Acc Drop / MF1 Drop / Evasion Rate | `adv_augmented_exp` Acc Drop / MF1 Drop / Evasion Rate |
| --- | ---: | --- | --- |
| All mutable, $\epsilon=0.05$ | `0.0504` | `0.0988` / `0.5919` / `43.53%` (`185/425`) | `0.0000` / `0.0331` / `0.24%` (`1/424`) |
| All mutable, $\epsilon=0.15$ | `0.1433` | `0.1484` / `0.7077` / `45.41%` (`193/425`) | `-0.0004` / `-0.0026` / `0.00%` (`0/424`) |
| All mutable, $\epsilon=0.30$ | `0.2827` | `0.1496` / `0.7088` / `38.82%` (`165/425`) | `0.0020` / `-0.0358` / `0.00%` (`0/424`) |
| All mutable, $\epsilon=0.50$ | `0.4686` | `0.1512` / `0.7317` / `53.65%` (`228/425`) | `0.0372` / `0.1880` / `1.89%` (`8/424`) |
| Timing & pkt-size, $\epsilon=0.05$ | `0.0307` | `0.0076` / `-0.0331` / `4.47%` (`19/425`) | `0.0016` / `0.0483` / `0.71%` (`3/424`) |
| Timing & pkt-size, $\epsilon=0.15$ | `0.0842` | `0.0408` / `0.0573` / `24.24%` (`103/425`) | `0.0020` / `-0.0367` / `1.42%` (`6/424`) |
| Timing & pkt-size, $\epsilon=0.30$ | `0.1645` | `0.0424` / `0.0985` / `25.41%` (`108/425`) | `0.0144` / `-0.0239` / `8.73%` (`37/424`) |
| Timing & pkt-size, $\epsilon=0.50$ | `0.2715` | `0.0428` / `0.1000` / `25.65%` (`109/425`) | `0.0312` / `0.1179` / `18.40%` (`78/424`) |

Top features driving evasion flips: `Init_Win_bytes_forward`, `Average Packet Size`, `Packet Length Mean`, `Avg Bwd Segment Size`, `Bwd Packet Length Mean`, and `Flow Duration`. Note that adversarial augmentation reduced centroid-targeted evasion dramatically (`45.41%` → `0.00%` at $\epsilon=0.15$), at a slight clean-accuracy trade-off (`0.9992` → `0.9984`, clean Macro F1 `0.8999` → `0.8758`).

---

## Phase 4: TreeSHAP Explainability & Faithfulness (`600` Stratified Flows)

- **Compute Overhead:** `0.794 s` for exact 15-class TreeSHAP (`41.10 s` total including plots & validation; peak RSS `267.0 MiB`).
- **Top 5 Global Features (`mean |SHAP|`):** `Init_Win_bytes_forward` (`1.0324`), `Destination Port` (`0.6758`), `Bwd Packet Length Std` (`0.6533`), `Init_Win_bytes_backward` (`0.6466`), `Average Packet Size` (`0.6339`).
- **Plots Generated:** `plots/shap_global_importance.png`, `plots/shap_global_summary.png`, `plots/shap_local_explanations.png`.
- **Faithfulness (Feature Ablation Probability Drop):**
  - Top-1 SHAP deletion: `0.0465` vs. Random-1: `0.0012` (**38.29×** more faithful)
  - Top-3 SHAP deletion: `0.0999` vs. Random-3: `0.0124` (**8.03×**)
  - Top-5 SHAP deletion: `0.1643` vs. Random-5: `0.0147` (**11.18×**)
  - Top-10 SHAP deletion: `0.1784` vs. Random-10: `0.0276` (**6.45×**)
- **Stability (Spearman Rank Correlation across 3 disjoint 200-flow subsamples):** `0.9856`, `0.9905`, `0.9864`.
- *(Note: TreeSHAP attributes feature contributions to model log-odds; it does not prove causal root cause in network traffic.)*

---

## Reproducibility Instructions
```powershell
cd C:\Users\kolik\OneDrive\Documents\Major\Cybersecurity-Agentic-AI\backend
python research_experiments\phase1_augmentation.py
python research_experiments\phase2_cross_dataset.py
python research_experiments\phase3_adversarial.py
python research_experiments\phase4_shap_explainability.py
python -m pytest research_experiments\test_research_experiments.py tests -q
```
