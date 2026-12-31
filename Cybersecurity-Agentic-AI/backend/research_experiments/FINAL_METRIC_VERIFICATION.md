# Final Metric & Methodology Verification Report

**Scope:** Read-only verification of Phases 1–4 in `backend/research_experiments/`.  
**Active Production Model (`active_model.joblib`) SHA-256:** `80249007AD4D7AB6A78584CE3E5E615A7DA2DB9B39E761C3F7F7226779BAB8DE` (unchanged).

---

## 1. Phase 3 Macro-F1 Verification & Interpretation Correction

### Exact Formula in `phase3_adversarial.py`
In `eval_adv()` (`backend/research_experiments/phase3_adversarial.py`), Macro F1 is computed as:
```python
precision_recall_fscore_support(y, p_pred, average="macro", zero_division=0)
macro_f1_drop = float(clean_mf1) - float(pert_mf1)
```
where `y` is the `2,500`-row evaluation sample and `labels` is **not** pinned to `list(range(15))`.

### Verified Clean vs. Perturbed Macro F1 (All Epsilons & Both Models)

| Profile | $\epsilon$ | `active_model` Clean $\rightarrow$ Perturbed MF1 (Drop) | `adv_augmented_exp` Clean $\rightarrow$ Perturbed MF1 (Drop) |
| --- | ---: | --- | --- |
| `all_mutable_flow_features` | `0.05` | `0.899856` $\rightarrow$ `0.307970` (`+0.591886`) | `0.875804` $\rightarrow$ `0.842678` (`+0.033125`) |
| `all_mutable_flow_features` | `0.15` | `0.899856` $\rightarrow$ `0.192150` (`+0.707706`) | `0.875804` $\rightarrow$ `0.878427` (`-0.002624`) |
| `all_mutable_flow_features` | `0.30` | `0.899856` $\rightarrow$ `0.191044` (`+0.708812`) | `0.875804` $\rightarrow$ `0.911625` (`-0.035821`) |
| `all_mutable_flow_features` | `0.50` | `0.899856` $\rightarrow$ `0.168188` (`+0.731668`) | `0.875804` $\rightarrow$ `0.687771` (`+0.188032`) |
| `timing_and_packet_size_only` | `0.05` | `0.899856` $\rightarrow$ `0.932936` (`-0.033080`) | `0.875804` $\rightarrow$ `0.827488` (`+0.048315`) |
| `timing_and_packet_size_only` | `0.15` | `0.899856` $\rightarrow$ `0.842542` (`+0.057313`) | `0.875804` $\rightarrow$ `0.912466` (`-0.036662`) |
| `timing_and_packet_size_only` | `0.30` | `0.899856` $\rightarrow$ `0.801335` (`+0.098521`) | `0.875804` $\rightarrow$ `0.899700` (`-0.023897`) |
| `timing_and_packet_size_only` | `0.50` | `0.899856` $\rightarrow$ `0.799816` (`+0.100040`) | `0.875804` $\rightarrow$ `0.757928` (`+0.117875`) |

### Interpretation Correction
- Positive `macro_f1_drop` indicates Macro-F1 **degradation** (`clean_mf1 > pert_mf1`).
- Negative `macro_f1_drop` (seen in 5 rows above, e.g., `-0.033080` at `timing_only, eps=0.05` for `active_model`) means `perturbed_macro_f1 > clean_macro_f1`. Because `labels=None` in `precision_recall_fscore_support`, `sklearn` averages over `unique(y, p_pred)`. When a perturbation eliminates a 0-support false-positive predicted class (which contributed `0.0` F1 to `clean_mf1`) or flips a single rare-class sample in a `2,500`-row subset, Macro F1 can increase artifactually. **Correction:** Negative `macro_f1_drop` must be reported as an unpinned-macro-averaging / small-support artifact, never as "adversarial perturbations improved model quality."

---

## 2. Phase 3 Model Fairness & Comparison Limitations
- **Identical Evaluation Flows:** Both `active_model` and `adv_augmented_experimental` were evaluated on the exact same `2,500`-row `X_eval` / `y_eval` (`random_state=42`).
- **Training Isolation:** `adv_augmented_experimental` was trained strictly on `X_tr` (`48,000` rows of a `60k` stratified sample, disjoint from `X_te` / `X_eval`), using `SimpleImputer` and `StandardScaler` fitted solely on `X_tr`.
- **Clean Baseline Metrics on `X_eval`:**
  - `active_model`: Clean Accuracy `0.9992`, Clean Macro F1 `0.899856`, Perturbed `BENIGN` FPR `0.0` (except `0.000482` at `timing_only, eps=0.05`).
  - `adv_augmented_experimental`: Clean Accuracy `0.9984`, Clean Macro F1 `0.875804`, Perturbed `BENIGN` FPR `0.0` (except `0.000964` at `timing_only, eps=0.05`).
- **Comparison Limitations:**
  1. `active_model.joblib` was originally trained on `160k` rows of `cicids2017_prepared.csv`, which can overlap with `X_eval` (drawn from the same CSV), whereas `adv_augmented_experimental` was trained strictly on `48k` disjoint rows.
  2. Each model used its own `StandardScaler` (`act_scl` vs. `scl_adv`), so equal $\epsilon$ in scaled space corresponds to slightly different raw-space step sizes.
  3. `adv_augmented_experimental` was trained against the same centroid-directed perturbation family ($\epsilon=0.25$) used in testing; this demonstrates defense against that specific perturbation family, not against adaptive white-box tree attacks.

---

## 3. Phase 1 Verification (5-Seed Baseline vs. SMOTE)
- **Exact Mean & Std (`ddof=0`):** All `baseline_summary` and `smote_summary` values in `phase1_augmentation_results.json` match `np.mean` and `np.std(..., ddof=0)` over the 5 seeds (`42, 101, 202, 303, 404`) to 6 decimal places.
- **Split Integrity:** Each seed used a 64/16/20 duplicate-aware split of the same deduplicated `100k` sample, with `SimpleImputer`, `StandardScaler`, and SMOTE (`NearestNeighbors`) fitted strictly on `train` (zero synthetic rows in `val` or `test`).
- **Sample-Count Limitation:** Test supports for rare classes are small (`Heartbleed=2`, `Sql Injection=4`, `XSS=5`, `Infiltration=7`, `Brute Force=12`, `Bot=15`), producing high cross-seed variance (e.g., `XSS` F1 std `±0.1468` baseline, `±0.1264` SMOTE). Gains on `XSS`, `Infiltration`, and `Bot` are directional evidence only, not proof of large-scale generalization.

---

## 4. Phase 2 Verification (Cross-Day Transfer)
- **Train/Test Direction & Disjointness:** `Wednesday_DoS`, `Thursday_Web_Infil`, and `Friday_Bot_Port_DDoS` come from separate capture-day CSVs. Each day was split 75/25 independently (`X_tr`, `X_te`), and models trained on Day A's `X_tr` were evaluated on Day B's `X_te` (`15,000` rows) using `SimpleImputer`/`StandardScaler` fitted strictly on Day A's `X_tr`.
- **Metric Formulas:** `attack_recall = TP_attack / total_attack` and `benign_fpr = FP_benign / total_benign` are verified exact.
- **Limitation:** `UNSW-NB15` and `TON_IoT` are not available locally; cross-day results measure CICIDS2017 inter-day shift only, not cross-dataset transfer.

---

## 5. Phase 4 Verification (TreeSHAP Faithfulness & Stability)
- **Methodology:** Exact C++ TreeSHAP (`pred_contribs=True`) on `active_model.joblib` over `600` stratified flows (`random_state=42`).
- **Faithfulness Ablation Consistency:** For each sample $i$, the top-$k$ ($k \in \{1,3,5,10\}$) features ranked by $|\text{SHAP}_{i,\text{pred\_idx}[i]}|$ (vs. $k$ random features sampled via `default_rng(42)`) are masked to `0.0` in standardized space (= training median), and the drop `mean(base_probs - masked_probs)` is computed consistently on the originally predicted class `pred_idx[i]`.

---

## 6. Safe vs. Prohibited Claims for the IEEE Paper

### Exact Claims Suitable for the IEEE Paper
- Across 5 seeds on a duplicate-aware `100k` CICIDS2017 split, training-only SMOTE improved mean Macro F1 from `0.8867 ± 0.0198` to `0.9002 ± 0.0225` (with `BENIGN` FPR `0.000807 ± 0.000155` $\rightarrow$ `0.000988 ± 0.000181`), while CTGAN was not executed due to missing dependencies and 8 GB RAM limits.
- Cross-day binary transfer across CICIDS2017 Wednesday/Thursday/Friday splits drops off-diagonal attack recall to `0.11%`–`28.85%`, and `UNSW-NB15`/`TON_IoT` share fewer than 35% of CICFlowMeter's 77 features.
- Under validity-constrained centroid-directed perturbations ($\epsilon=0.05$–$0.50$), `active_model.joblib` exhibits `38.82%`–`53.65%` evasion on all mutable features (`4.47%`–`25.65%` on timing/packet-size features only), which drops to `0.00%`–`1.89%` (`0.71%`–`18.40%` timing-only) in an offline adversarially augmented model trained on the same perturbation family.
- Exact TreeSHAP (`0.794 s` for 600 flows) achieved `6.45×`–`38.29×` higher probability-drop faithfulness than random feature ablation and `0.9856`–`0.9905` Spearman rank stability across 3 disjoint 200-flow subsamples.

### Claims That Must NOT Be Made
- Do **not** claim CTGAN, UNSW-NB15, or TON_IoT experiments were executed.
- Do **not** claim negative `macro_f1_drop` values prove adversarial perturbations improved robustness.
- Do **not** claim `adv_augmented_experimental` is robust against all adversarial attacks or ready for production.
- Do **not** claim TreeSHAP proves causal root cause in network traffic.
