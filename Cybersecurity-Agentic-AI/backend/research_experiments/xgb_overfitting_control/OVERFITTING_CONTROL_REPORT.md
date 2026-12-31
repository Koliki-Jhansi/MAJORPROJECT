# Controlled XGBoost Overfitting-Reduction Experiment Report

- **Random Seed:** `42`
- **Production Model (`active_model.joblib`) SHA-256:** `80249007AD4D7AB6A78584CE3E5E615A7DA2DB9B39E761C3F7F7226779BAB8DE` (**unchanged, inactive candidates only**)
- **Features / Classes:** 77 features / 15 classes

## 1. Dataset & Duplicate Audit
- **Raw rows loaded across 8 capture-day CSVs:** 77,193
- **Conflicting-label feature vectors excluded:** 5
- **Clean split sizes (zero feature-vector overlap):** Train = 37,013 | Val = 12,095 | Test = 12,019 | Cross-Day Monday BENIGN = 11,837

## 2. Baseline vs. Regularized Candidates (Held-Out Test & Cross-Day Monday)
| Model | depth | mcw | lambda | alpha | Best Iter | Train Acc | Test Acc | Gen Gap | Test Macro F1 | Test Weighted F1 | Test BENIGN FPR | Monday BENIGN FPR |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **active_model_baseline** | 8 | 1 | 1 | 0.0 | 150 | 0.9833 | 0.9629 | 0.0204 | 0.8775 | 0.9569 | 0.0000 | 0.0004 |
| cand_d4_mcw3_l1_a01 | 4 | 3 | 1 | 0.1 | 147 | 0.9923 | 0.9370 | 0.0553 | 0.7946 | 0.9203 | 0.0005 | 0.0009 |
| cand_d4_mcw5_l3_a05 | 4 | 5 | 3 | 0.5 | 198 | 0.9922 | 0.9349 | 0.0573 | 0.7210 | 0.9180 | 0.0005 | 0.0010 |
| cand_d4_mcw5_l5_a10 | 4 | 5 | 5 | 1.0 | 198 | 0.9918 | 0.9346 | 0.0572 | 0.7231 | 0.9176 | 0.0008 | 0.0011 |
| cand_d5_mcw3_l1_a01 **(Best)** | 5 | 3 | 1 | 0.1 | 147 | 0.9943 | 0.9416 | 0.0527 | 0.8004 | 0.9252 | 0.0006 | 0.0009 |
| cand_d5_mcw3_l3_a05 | 5 | 3 | 3 | 0.5 | 144 | 0.9935 | 0.9407 | 0.0528 | 0.7819 | 0.9243 | 0.0006 | 0.0008 |
| cand_d5_mcw5_l3_a05 | 5 | 5 | 3 | 0.5 | 144 | 0.9928 | 0.9400 | 0.0528 | 0.7346 | 0.9235 | 0.0005 | 0.0009 |
| cand_d5_mcw5_l5_a10 | 5 | 5 | 5 | 1.0 | 147 | 0.9918 | 0.9393 | 0.0525 | 0.7019 | 0.9228 | 0.0006 | 0.0009 |
| cand_d6_mcw3_l1_a01 | 6 | 3 | 1 | 0.1 | 155 | 0.9955 | 0.9398 | 0.0557 | 0.8185 | 0.9235 | 0.0006 | 0.0006 |
| cand_d6_mcw3_l3_a05 | 6 | 3 | 3 | 0.5 | 188 | 0.9954 | 0.9409 | 0.0545 | 0.8108 | 0.9248 | 0.0008 | 0.0009 |
| cand_d6_mcw5_l3_a10 | 6 | 5 | 3 | 1.0 | 149 | 0.9934 | 0.9396 | 0.0538 | 0.7341 | 0.9232 | 0.0006 | 0.0008 |
| cand_d6_mcw5_l5_a05 | 6 | 5 | 5 | 0.5 | 147 | 0.9932 | 0.9385 | 0.0547 | 0.7099 | 0.9221 | 0.0003 | 0.0008 |
| cand_d6_mcw5_l5_a10 | 6 | 5 | 5 | 1.0 | 149 | 0.9930 | 0.9388 | 0.0542 | 0.7100 | 0.9223 | 0.0005 | 0.0008 |

## 3. Per-Day Test Accuracy (Baseline vs. Best Candidate)
| Capture Day | Baseline Acc | Best Candidate Acc |
| --- | ---: | ---: |
| Tuesday | 0.9943 | 0.9972 |
| Wednesday | 0.9945 | 0.9384 |
| Thursday_AM | 0.8508 | 0.8243 |
| Thursday_PM | 1.0000 | 1.0000 |
| Friday_AM | 0.8259 | 0.7471 |
| Friday_PortScan | 0.9996 | 0.9978 |
| Friday_DDoS | 0.9996 | 0.9979 |

## 4. Per-Class Test Performance (Best Candidate vs. Baseline)
| Class | Support | Baseline Prec | Baseline Rec | Best Prec | Best Rec | Best F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| BENIGN | 6448 | 0.9557 | 1.0000 | 0.9297 | 0.9994 | 0.9633 |
| Bot | 394 | 1.0000 | 0.3096 | 0.0000 | 0.0000 | 0.0000 |
| DDoS | 1200 | 1.0000 | 0.9992 | 1.0000 | 0.9975 | 0.9987 |
| DoS GoldenEye | 400 | 1.0000 | 0.9950 | 0.9900 | 0.9950 | 0.9925 |
| DoS Hulk | 304 | 0.9967 | 0.9967 | 1.0000 | 0.8092 | 0.8945 |
| DoS Slowhttptest | 361 | 0.9917 | 0.9917 | 0.9249 | 0.9889 | 0.9558 |
| DoS slowloris | 376 | 0.9947 | 0.9894 | 0.9939 | 0.8723 | 0.9292 |
| FTP-Patator | 559 | 1.0000 | 0.9857 | 0.9982 | 0.9911 | 0.9946 |
| Heartbleed | 3 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 |
| Infiltration | 8 | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 |
| PortScan | 1110 | 0.9991 | 0.9991 | 0.9964 | 0.9955 | 0.9959 |
| SSH-Patator | 430 | 1.0000 | 0.9953 | 0.9977 | 1.0000 | 0.9988 |
| Web Attack - Brute Force | 290 | 0.7596 | 0.7517 | 0.6964 | 0.7276 | 0.7116 |
| Web Attack - Sql Injection | 5 | 0.4444 | 0.8000 | 0.5000 | 0.2000 | 0.2857 |
| Web Attack - XSS | 131 | 0.4407 | 0.3969 | 0.3043 | 0.2672 | 0.2846 |

## 5. Limitations
- CICIDS2017 attack families are each concentrated on a single capture day; therefore, chronological within-day blocks (60/20/20) are required so all 15 classes have training support, while Monday provides a 100% unseen cross-day BENIGN generalization check.
- Rare classes (`Heartbleed`, `Infiltration`, `Web Attack - Sql Injection`) have very small absolute sample counts even when preserved in full, causing higher variance in per-class F1.
- Experimental candidates remain inactive under `backend/research_experiments/xgb_overfitting_control/models/` and do not replace `active_model.joblib`.
