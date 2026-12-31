# Diagnostic Analysis: Why Regularized Candidates Underperformed Production Baseline

- **Production Model (`active_model.joblib`) SHA-256:** `80249007AD4D7AB6A78584CE3E5E615A7DA2DB9B39E761C3F7F7226779BAB8DE` (unchanged)
- **Feature Order Identical (77 features):** `True`
- **Class Order Identical (15 classes):** `True`

## 1. Training Data & Split Methodology Audit
- **Production `active_model` Training Size:** `160000` rows (from `200000` cleaned random-stratified rows across all CSVs)
- **Candidate Training Size:** `37013` rows (chronological 60% block per capture-day CSV with `max_per_file=12,000` and strict deduplication)
- **Scaler Mean / Scale L2 Difference:** `mean_L2 = 3029640.0038`, `scale_L2 = 11659389.2066`

## 2. Controlled Ablation on Identical Held-Out Test Set (N=12,019)
| Model | Train Data | Accuracy | Macro F1 | Weighted F1 | Bot Recall |
| --- | --- | ---: | ---: | ---: | ---: |
| `active_model` (depth=8, baseline) | ~128k random-stratified | 0.9629 | 0.8775 | 0.9569 | 0.3096 |
| `unreg_d8_same_37k` (depth=8, **ablation**) | 37,013 chronological | 0.9383 | 0.8225 | 0.9221 | 0.0000 |
| `cand_d5_mcw3_l1_a01` (depth=5, reg) | 37,013 chronological | 0.9416 | 0.8004 | 0.9252 | 0.0000 |
| `cand_d6_mcw3_l1_a01` (depth=6, reg) | 37,013 chronological | 0.9398 | 0.8185 | 0.9235 | 0.0000 |

## 3. Per-Day Accuracy Comparison
| Capture Day | Test N | `active_model` | `unreg_d8_same_37k` | `cand_d5` | `cand_d6` |
| --- | ---: | ---: | ---: | ---: | ---: |
| Tuesday | 1764 | 0.9943 | 0.9966 | 0.9972 | 0.9972 |
| Wednesday | 1833 | 0.9945 | 0.9160 | 0.9384 | 0.9302 |
| Thursday_AM | 1019 | 0.8508 | 0.8224 | 0.8243 | 0.8155 |
| Thursday_PM | 1179 | 1.0000 | 1.0000 | 1.0000 | 1.0000 |
| Friday_AM | 1562 | 0.8259 | 0.7478 | 0.7471 | 0.7471 |
| Friday_PortScan | 2286 | 0.9996 | 0.9978 | 0.9978 | 0.9978 |
| Friday_DDoS | 2376 | 0.9996 | 0.9996 | 0.9979 | 0.9987 |

## 4. Bot (Friday_AM) & Wednesday Error Investigation
- **`Bot` Test Predictions (`N=394`):**
  - `active_model`: `{'BENIGN': 272, 'Bot': 122}`
  - `unreg_d8_same_37k`: `{'BENIGN': 394}`
  - `cand_d5_mcw3_l1_a01`: `{'BENIGN': 394}`
  - `cand_d6_mcw3_l1_a01`: `{'BENIGN': 394}`
- **Wednesday `cand_d5` Top Misclassifications:** `{'DoS Hulk -> BENIGN': 52, 'DoS slowloris -> DoS Slowhttptest': 25, 'DoS slowloris -> BENIGN': 22, 'DoS Hulk -> PortScan': 4, 'DoS Slowhttptest -> DoS slowloris': 2, 'DoS Slowhttptest -> BENIGN': 2, 'DoS Hulk -> DoS GoldenEye': 2, 'DoS GoldenEye -> DoS Slowhttptest': 2}`

## 5. Top Confusions Across Models
- **`active_model`:** `[{'actual': 'Bot', 'predicted': 'BENIGN', 'count': 272}, {'actual': 'Web Attack - XSS', 'predicted': 'Web Attack - Brute Force', 'count': 69}, {'actual': 'Web Attack - Brute Force', 'predicted': 'Web Attack - XSS', 'count': 66}, {'actual': 'Web Attack - XSS', 'predicted': 'BENIGN', 'count': 8}, {'actual': 'FTP-Patator', 'predicted': 'BENIGN', 'count': 7}]`
- **`unreg_d8_same_37k`:** `[{'actual': 'Bot', 'predicted': 'BENIGN', 'count': 394}, {'actual': 'Web Attack - XSS', 'predicted': 'Web Attack - Brute Force', 'count': 89}, {'actual': 'Web Attack - Brute Force', 'predicted': 'Web Attack - XSS', 'count': 85}, {'actual': 'DoS slowloris', 'predicted': 'DoS Slowhttptest', 'count': 80}, {'actual': 'DoS Hulk', 'predicted': 'BENIGN', 'count': 37}]`
- **`cand_d5_mcw3_l1_a01`:** `[{'actual': 'Bot', 'predicted': 'BENIGN', 'count': 394}, {'actual': 'Web Attack - XSS', 'predicted': 'Web Attack - Brute Force', 'count': 89}, {'actual': 'Web Attack - Brute Force', 'predicted': 'Web Attack - XSS', 'count': 79}, {'actual': 'DoS Hulk', 'predicted': 'BENIGN', 'count': 52}, {'actual': 'DoS slowloris', 'predicted': 'DoS Slowhttptest', 'count': 25}]`

## 6. Root Cause & Recommended Next Experiment
- **Primary Root Cause (Chronological Within-Day Shift + 4.3x Smaller Training Set, NOT Regularization):**
  - On the exact same 37,013 chronological training split, unregularized `unreg_d8_same_37k` (`max_depth=8`) achieved **lower** overall accuracy (`0.9383` vs `0.9416`), **lower** Wednesday accuracy (`0.9160` vs `0.9384`), and the **same `0.0000` `Bot` recall** (all 394 test `Bot` flows classified as `BENIGN`) compared to regularized `cand_d5_mcw3_l1_a01`.
  - Therefore, regularization did **not** cause the degradation; in fact, `cand_d5_mcw3_l1_a01` outperformed the unregularized depth-8 model on the identical split.
  - The gap relative to `active_model` (`0.9629` accuracy, `0.3096` `Bot` recall) is explained by: (1) `active_model` having 4.3x more training rows (`160,000` vs `37,013`) sampled randomly across the full day (covering late-day `Bot` and `DoS Hulk` bursts absent from the first 60% chronological block), and (2) severe within-day temporal distribution shift in `Friday_AM` (`Bot`) and `Wednesday` (`DoS Hulk` / `DoS slowloris`).
- **Recommended Next Experiment:**
  1. Train the same controlled regularization grid (`cand_d5_mcw3_l1_a01` and `cand_d6_mcw3_l1_a01` vs. unregularized `max_depth=8`) on a **duplicate-free 160,000-row stratified split** (matching `active_model`'s training budget while strictly enforcing zero feature-vector overlap with the held-out test set) to measure the true effect of regularization at equal data scale.
  2. Evaluate **class-weighted / focal-style sample weighting** for `Bot`, `Web Attack - XSS`, and `Web Attack - Sql Injection` on non-overlapping chronological and stratified splits.
