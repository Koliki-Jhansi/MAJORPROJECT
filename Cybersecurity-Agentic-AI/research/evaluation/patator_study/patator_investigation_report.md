# Focused Unseen-Day & Patator Generalization Investigation Report

**Script:** `research/evaluation/patator_study/run_patator_investigation.py`  
**Raw Results:** `research/evaluation/patator_study/patator_investigation_results.json`  
**Runtime:** `1,241.08 s`  
**Safety:** `active_model.joblib` (SHA-256 `80249007AD4D7AB6A78584CE3E5E615A7DA2DB9B39E761C3F7F7226779BAB8DE`), experimental models, and PostgreSQL 19 records were **not** modified; the 30% untouched Tuesday test set (`133,773` rows) was never used for training or tuning.

---

## 1. Tuesday Data Audit (`Tuesday-WorkingHours.pcap_ISCX.csv`)

| Metric | Value |
| --- | ---: |
| Total rows | 445,909 (`432,074` BENIGN, `7,938` FTP-Patator, `5,897` SSH-Patator) |
| Missing / Inf cells (across 77 features) | `201` NaN cells, `327` Inf cells |
| Exact 77-feature duplicates (total) | 24,089 |
| Distinct 77-feature flows | `412,668` BENIGN, `5,933` FTP-Patator, `3,219` SSH-Patator |
| Exact Patator-vs-BENIGN feature overlaps (label conflicts) | **0** (`0` FTP-Patator, `0` SSH-Patator) |

---

## 2. Top Distinguishing Features (Computed Strictly on 70% Tuesday Training Split)

| Rank | Feature | ANOVA F-Score | BENIGN Median (Mean) | Patator Median (Mean) |
| ---: | --- | ---: | ---: | ---: |
| 1 | `SYN Flag Count` | 9,123.69 | 0.0 (0.0534) | 0.0 (0.2854) |
| 2 | `Fwd PSH Flags` | 9,123.69 | 0.0 (0.0534) | 0.0 (0.2854) |
| 3 | `Min Packet Length` | 5,968.04 | 0.0 (20.5866) | 0.0 (0.0000) |
| 4 | `Bwd Packet Length Min` | 4,760.72 | 0.0 (51.9306) | 0.0 (0.0000) |
| 5 | `PSH Flag Count` | 3,667.29 | 0.0 (0.2336) | 0.0 (0.4997) |
| 6 | `Fwd Packet Length Min` | 2,897.32 | 0.0 (21.2407) | 0.0 (0.0169) |
| 7 | `Average Packet Size` | 2,379.92 | 75.10 (124.2689) | 12.17 (25.5846) |
| 8 | `Avg Bwd Segment Size` | 2,289.05 | 81.00 (175.0395) | 0.00 (21.7834) |
| 9 | `Bwd Packet Length Mean` | 2,289.05 | 81.00 (175.0395) | 0.00 (21.7834) |
| 10 | `Init_Win_bytes_forward` | 2,220.01 | 61.0 (7,156.26) | 259.0 (14,713.41) |
| 11 | `ACK Flag Count` | 2,105.67 | 0.0 (0.2856) | 1.0 (0.5003) |
| 12 | `Destination Port` | 2,069.10 | 80.0 (9,184.66) | 21.0 (21.43) |

---

## 3. Untouched Tuesday Holdout Comparison (`133,773` rows: `129,623` BENIGN, `2,381` FTP-Patator, `1,769` SSH-Patator)

| Model | Accuracy | `BENIGN` FPR (`FP`) | `FTP-Patator` P / R / F1 | `SSH-Patator` P / R / F1 |
| --- | ---: | ---: | ---: | ---: |
| `active_model.joblib` (frozen prod) | 0.999387 | 0.000193 (25) | 1.0000 / 0.9782 / 0.9890 | 0.9994 / 0.9972 / 0.9983 |
| `cand_1_mild_reg` (200k dedup) | **0.999753** | 0.000201 (26) | 1.0000 / 0.9987 / 0.9994 | 0.9994 / 0.9977 / 0.9986 |
| `unseen_tuesday_no_patator_in_train` (`Mon+Wed+Thu+Fri`) | 0.966481 | 0.002577 (334) | 0.0000 / 0.0000 / 0.0000 | 0.0000 / 0.0000 / 0.0000 |
| `alt1_plus_tuesday_train_unweighted` | 0.999694 | 0.000309 (40) | **1.0000 / 1.0000 / 1.0000** | **1.0000 / 0.9994 / 0.9997** |
| `alt2_plus_tuesday_train_mild_weight_cap3` | 0.999701 | 0.000309 (40) | 0.9992 / 1.0000 / 0.9996 | 0.9994 / 1.0000 / 0.9997 |
| `alt3_plus_tuesday_train_top30_features` | 0.999178 | 0.000841 (109) | 1.0000 / 0.9996 / 0.9998 | 0.9994 / 1.0000 / 0.9997 |

### Confusion Matrices (`[BENIGN, FTP-Patator, SSH-Patator, Other_Attack]`)
- `active_model`: `[[129598, 0, 1, 24], [51, 2329, 0, 1], [5, 0, 1764, 0], [0, 0, 0, 0]]`
- `cand_1_mild_reg`: `[[129597, 0, 1, 25], [3, 2378, 0, 0], [4, 0, 1765, 0], [0, 0, 0, 0]]`
- `unseen_tuesday_no_patator_in_train`: `[[129289, 0, 0, 334], [2381, 0, 0, 0], [1764, 0, 0, 5], [0, 0, 0, 0]]`
- `alt1_plus_tuesday_train_unweighted`: `[[129583, 0, 0, 40], [0, 2381, 0, 0], [1, 0, 1768, 0], [0, 0, 0, 0]]`
- `alt2_plus_tuesday_train_mild_weight_cap3`: `[[129583, 2, 1, 37], [0, 2381, 0, 0], [0, 0, 1769, 0], [0, 0, 0, 0]]`
- `alt3_plus_tuesday_train_top30_features`: `[[129514, 0, 1, 108], [1, 2380, 0, 0], [0, 0, 1769, 0], [0, 0, 0, 0]]`

---

## 4. Root-Cause Conclusion

1. **Why Patator is classified as `BENIGN` when Tuesday is held out:** It is **not** caused by label conflicts (`0` exact overlaps between Patator and `BENIGN`), missing values (`201` NaN / `327` Inf cells), or lack of discriminative features (when Patator is in training, `cand_1_mild_reg` achieves `0.9994`/`0.9986` F1 and `alt1` achieves `1.0000`/`0.9997` F1). Instead, it is caused by **closed-set supervised model limitation + dataset shift**: when `FTP-Patator` and `SSH-Patator` are absent from training (`Mon+Wed+Thu+Fri`), the classifier has zero Patator decision boundaries, and short TCP brute-force flows resemble normal `BENIGN` sessions more than volumetric `DDoS`/`DoS` or `PortScan`, causing `2,381/2,381` `FTP-Patator` and `1,764/1,769` `SSH-Patator` flows to fall into `BENIGN`.
2. **Controlled alternatives:** Adding Tuesday training records (`alt1`) completely resolves Patator detection (`1.0000`/`0.9997` F1) without oversampling; mild weighting (`alt2`) adds `3` benign-to-Patator FPs (`2` FTP, `1` SSH) at the same `40` total `BENIGN` FPs; top-30 feature selection (`alt3`) increases `BENIGN` false positives (`40` → `109`) and is not recommended.
