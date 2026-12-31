# Equal-Scale (160,000-Row) Controlled XGBoost Experiment Report

- **Random Seed:** `42`
- **Production Model (`active_model.joblib`) SHA-256:** `80249007AD4D7AB6A78584CE3E5E615A7DA2DB9B39E761C3F7F7226779BAB8DE` (**unchanged, all experimental models inactive**)
- **Splits (Zero Feature-Vector Overlap Verified):** Train = `160,000` | Val = `20,000` | Stratified Test = `40,000` | Chronological Test = `47,933` | Cross-Day Monday = `14,767`
- **Conflicting-Label Hashes Excluded:** `44`

## 1. Stratified Test Evaluation (N=40,000, Duplicate-Free)
| Model | Group | Train Acc | Strat Acc | Strat Macro F1 | Strat Weighted F1 | Strat BENIGN FPR | Monday BENIGN FPR |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| orig_d8 | unweighted | 0.9987 | 0.9958 | 0.8989 | 0.9956 | 0.0018 | 0.0006 |
| reg_d5 | unweighted | 0.9976 | 0.9960 | 0.8559 | 0.9957 | 0.0018 | 0.0005 |
| reg_d6 | unweighted | 0.9979 | 0.9958 | 0.8878 | 0.9955 | 0.0018 | 0.0003 |
| reg_d5_weighted | weighted | 0.9971 | 0.9951 | 0.9007 | 0.9953 | 0.0025 | 0.0003 |
| reg_d6_weighted **(Best)** | weighted | 0.9974 | 0.9953 | 0.9036 | 0.9954 | 0.0025 | 0.0004 |

## 2. Chronological Test Evaluation (Unseen Final 15% of Each Capture Day)
| Model | Chrono Acc | Chrono Macro F1 | Chrono Weighted F1 | Chrono BENIGN FPR | Bot Recall | XSS Recall | SQLi Recall |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| orig_d8 | 0.9815 | 0.8182 | 0.9802 | 0.0010 | 0.4237 | 0.1633 | 0.2500 |
| reg_d5 | 0.9874 | 0.8090 | 0.9864 | 0.0008 | 0.3797 | 0.2449 | 0.0000 |
| reg_d6 | 0.9872 | 0.7881 | 0.9862 | 0.0007 | 0.3932 | 0.2551 | 0.0000 |
| reg_d5_weighted | 0.9889 | 0.8276 | 0.9889 | 0.0011 | 0.7831 | 0.6531 | 0.2500 |
| reg_d6_weighted | 0.9896 | 0.8519 | 0.9896 | 0.0011 | 0.7797 | 0.5816 | 0.5000 |

## 3. Stratified Test Minority-Class Recall Comparison
| Model | Bot Prec / Rec | XSS Prec / Rec | SQLi Prec / Rec | Infiltration Prec / Rec | Heartbleed Prec / Rec |
| --- | --- | --- | --- | --- | --- |
| orig_d8 | 0.9347 / 0.9087 | 0.4898 / 0.2857 | 1.0000 / 0.5000 | 1.0000 / 0.6000 | 1.0000 / 1.0000 |
| reg_d5 | 0.9350 / 0.9127 | 0.5610 / 0.2738 | 0.0000 / 0.0000 | 1.0000 / 0.6000 | 1.0000 / 1.0000 |
| reg_d6 | 0.9312 / 0.9127 | 0.5217 / 0.2857 | 1.0000 / 0.5000 | 1.0000 / 0.4000 | 1.0000 / 1.0000 |
| reg_d5_weighted | 0.8781 / 0.9722 | 0.4154 / 0.6429 | 1.0000 / 0.5000 | 1.0000 / 0.6000 | 1.0000 / 1.0000 |
| reg_d6_weighted | 0.8781 / 0.9722 | 0.4390 / 0.6429 | 1.0000 / 0.5000 | 1.0000 / 0.6000 | 1.0000 / 1.0000 |

## 4. Limitations & Remaining Data Leakage Risks
- **Within-Day Burst Correlation:** Although exact 77-feature duplicates are strictly excluded across splits (`zero_overlap_verified=True`), CICIDS2017 flows from the same attack session or burst can still share near-identical timing/byte statistics in stratified splits, which is why chronological evaluation is reported separately.
- **Rare-Class Sample Scarcity:** `Heartbleed` and `Web Attack - Sql Injection` have very few distinct records in CICIDS2017, limiting statistical power.
- **Inactive Status:** All 5 models remain inactive under `backend/research_experiments/xgb_equal_scale/models/`.
