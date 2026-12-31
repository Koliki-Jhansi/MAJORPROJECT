# Independent Robustness & Calibration Evaluation Report

- **Random Seed:** `42`
- **Production Model (`active_model.joblib`) SHA-256:** `80249007AD4D7AB6A78584CE3E5E615A7DA2DB9B39E761C3F7F7226779BAB8DE` (**unchanged, all experimental models inactive**)
- **Session Grouping Strategy:** Contiguous capture-burst groups of 250 flows per (capture_day, Label) via StratifiedGroupKFold
- **Explicit Session Columns in `MachineLearningCVE`:** `[]` (none present; contiguous capture-burst grouping used instead)
- **Split Sizes (Zero Group & Hash Overlap):** Train = `117,600` (503 groups) | Val = `38,917` (167 groups) | Test = `39,332` (167 groups)

## 1. Identical Session-Grouped Test Comparison & Calibration
| Model | Acc | Macro F1 | Weighted F1 | BENIGN FPR | Log Loss | Brier Score | ECE (10-bin) | High-Conf (>=0.90) Err |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| active_model | 0.9856 | 0.8113 | 0.9831 | 0.0005 | 0.0388 | 0.0214 | 0.0079 | 0.0050 |
| reg_d6_weighted_from_equal_scale | 0.9939 | 0.9502 | 0.9939 | 0.0011 | 0.0155 | 0.0087 | 0.0026 | 0.0003 |
| reg_d6_grouped_w1x | 0.9829 | 0.8401 | 0.9777 | 0.0005 | 0.0431 | 0.0252 | 0.0112 | 0.0067 |
| reg_d6_grouped_w2x | 0.9842 | 0.8630 | 0.9807 | 0.0006 | 0.0393 | 0.0232 | 0.0094 | 0.0056 |
| reg_d6_grouped_w3x | 0.9851 | 0.8737 | 0.9824 | 0.0006 | 0.0369 | 0.0215 | 0.0081 | 0.0044 |
| reg_d6_grouped_w5x | 0.9859 | 0.8841 | 0.9837 | 0.0006 | 0.0340 | 0.0200 | 0.0073 | 0.0036 |

## 2. Focus Minority Classes (Heartbleed, Sql Injection, XSS, Bot)
| Model | Heartbleed (P / R / F1 / n) | Sql Injection (P / R / F1 / n) | XSS (P / R / F1 / n) | Bot (P / R / F1 / n) |
| --- | --- | --- | --- | --- |
| active_model | 0.000 / 0.000 / 0.000 (0) | 0.000 / 0.000 / 0.000 (0) | 0.646 / 0.328 / 0.435 (250) | 0.967 / 0.311 / 0.471 (466) |
| reg_d6_weighted_from_equal_scale | 0.000 / 0.000 / 0.000 (0) | 0.000 / 0.000 / 0.000 (0) | 0.737 / 0.820 / 0.776 (250) | 0.951 / 0.839 / 0.892 (466) |
| reg_d6_grouped_w1x | 0.000 / 0.000 / 0.000 (0) | 0.000 / 0.000 / 0.000 (0) | 0.647 / 0.132 / 0.219 (250) | 0.934 / 0.122 / 0.216 (466) |
| reg_d6_grouped_w2x | 0.000 / 0.000 / 0.000 (0) | 0.000 / 0.000 / 0.000 (0) | 0.637 / 0.260 / 0.369 (250) | 0.917 / 0.215 / 0.348 (466) |
| reg_d6_grouped_w3x | 0.000 / 0.000 / 0.000 (0) | 0.000 / 0.000 / 0.000 (0) | 0.629 / 0.312 / 0.417 (250) | 0.923 / 0.283 / 0.433 (466) |
| reg_d6_grouped_w5x | 0.000 / 0.000 / 0.000 (0) | 0.000 / 0.000 / 0.000 (0) | 0.630 / 0.416 / 0.501 (250) | 0.938 / 0.322 / 0.479 (466) |

## 3. Limitations & Possible Data Leakage
- **`MachineLearningCVE` Lacks Explicit Session IDs:** `Flow ID`, `Source IP`, `Destination IP`, and `Timestamp` are absent in `MachineLearningCVE`; contiguous 250-flow burst grouping mitigates adjacent-flow leakage within a capture day, but cannot guarantee separation of multi-burst attacks from the same source IP.
- **`active_model` & `reg_d6_weighted_from_equal_scale` Overlap Risk:** When evaluated on the independent session-grouped test set, those two previously trained artifacts may have seen flows from the same capture day during their earlier random/stratified training; the `reg_d6_grouped_w*x` sweep models are trained strictly on the disjoint session-grouped training split.
- **Rare Class Variance:** `Heartbleed` and `Web Attack - Sql Injection` have single-digit test support, making recall sensitive to which burst group lands in test.
