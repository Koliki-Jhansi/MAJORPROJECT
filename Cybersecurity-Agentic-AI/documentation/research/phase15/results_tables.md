# Verified Experimental Results Tables (Phase 15)

Each table below corresponds to an **independent experimental protocol** and must not be merged across protocols.

---

## Table 1: In-Distribution 15-Class XGBoost Baseline (`cicids2017_xgb_200k_clean`)
*Source*: [latest_evaluation.json](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/trained_models/latest_evaluation.json) | *Protocol*: 80/20 stratified split (`160,000` train / `40,000` holdout) from `cicids2017_prepared.csv` (`200,000` stratified sample across all 8 days, `77` features).

| Evaluation Mode | Accuracy | Macro F1 | Weighted F1 | Macro/Weighted Precision | Macro/Weighted Recall | FPR |
|---|---:|---:|---:|---:|---:|---:|
| 20% Holdout (`40,000` rows) | `0.998400` (`99.84%`) | `0.896985` | `0.998361` | `0.998346` (weighted) | `0.998400` (weighted) | `0.000752` |
| 5-Fold Stratified CV | `0.998490 ± 0.000115` | `0.885958 ± 0.011670` | `0.998455 ± 0.000110` | `0.998448 ± 0.000104` | `0.998490 ± 0.000115` | `0.000698 ± 0.000098` |

---

## Table 2: Strict Unseen-Day Benign Generalization (Phase 10B — Monday Excluded)
*Source*: [phase10b_results.json](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/documentation/research/phase10/phase10b_results.json) | *Protocol*: Experimental 15-class model trained solely on 7 non-Monday CSVs (`151,788` train / `37,948` 7-day holdout); transform-only evaluation on `494,407` eligible (`471,043` unique) Monday `BENIGN` rows after excluding `35,511` union `X_train` overlaps.

| Model | Subset | Evaluated `BENIGN` Rows | True Negatives | False Positives | Monday FPR | Specificity / `BENIGN` Recall |
|---|---|---:|---:|---:|---:|---:|
| Experimental 7-Day XGBoost | All Eligible | 494,407 | 494,293 | 114 | **`0.000231` (`0.0231%`)** | `0.999769` (`99.9769%`) |
| Frozen Active XGBoost (trained w/ Monday) | All Eligible | 494,407 | 494,381 | 26 | `0.000053` (`0.0053%`) | `0.999947` (`99.9947%`) |
| Experimental 7-Day XGBoost | Unique Eligible | 471,043 | 470,930 | 113 | `0.000240` (`0.0240%`) | `0.999760` (`99.9760%`) |
| Frozen Active XGBoost (trained w/ Monday) | Unique Eligible | 471,043 | 471,017 | 26 | `0.000055` (`0.0055%`) | `0.999945` (`99.9945%`) |

*(7-day in-distribution holdout for experimental model: `37,948` rows, Accuracy `0.998788`, Macro F1 `0.913801`, Weighted F1 `0.998751`.)*

---

## Table 3: Unseen Attack-Family Evaluation (Phase 11B — Tuesday Excluded)
*Source*: [phase11b_results.json](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/documentation/research/phase11/phase11b_results.json) (audited in Phase 11C) | *Protocol*: 13-class XGBoost trained on 7 non-Tuesday CSVs (`152,390` train / `38,098` holdout; `FTP-Patator` and `SSH-Patator` absent); binary `ATTACK` vs `BENIGN` on Tuesday after excluding `5,164` `BENIGN` `X_train` overlaps.

| Tuesday Subset | Binary CM `[[TN, FP], [FN, TP]]` | `FTP-Patator` Recall | `SSH-Patator` Recall | Combined Unseen-Attack Recall | `BENIGN` FPR | Specificity | Binary F1 |
|---|---|---:|---:|---:|---:|---:|---:|
| All Eligible (`440,745`) | `[[426603, 307], [13815, 20]]` | `0.0126%` (`1/7938`) | `0.3222%` (`19/5897`) | **`0.1446%` (`20/13835`)** | `0.0719%` | `99.9281%` | `0.0028` |
| Unique Eligible (`419,760`) | `[[410402, 206], [9132, 20]]` | `0.0169%` (`1/5933`) | `0.5902%` (`19/3219`) | `0.2185%` (`20/9152`) | `0.0502%` | `99.9498%` | `0.0043` |

*(7-day 13-class holdout for Phase 11B model: `38,098` rows, Accuracy `0.998005`, Macro F1 `0.852170`, Weighted F1 `0.997937`.)*

---

## Table 4: `BENIGN`-Only Isolation Forest Unseen Attack-Family Results (Phase 12B)
*Source*: [phase12b_results.json](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/documentation/research/phase12/phase12b_results.json) | *Protocol*: `IsolationForest(n_estimators=200, max_samples=256)` fitted on `120,123` 7-day `BENIGN` rows; thresholds calibrated on `30,031` 7-day `BENIGN` validation rows; evaluated on exact same `440,745` (`419,760` unique) Tuesday rows.

| Target Val FPR | Calibrated Threshold (`>`) | Actual Val FPR | Tuesday CM `[[TN, FP], [FN, TP]]` (All) | Tuesday Combined Attack Recall | Tuesday `BENIGN` FPR (All / Unique) | IF ROC-AUC (All / Unique) | IF PR-AUC (All / Unique) |
|---:|---:|---:|---|---:|---:|---:|---:|
| 0.1% | `+0.215145` | 0.1032% | `[[426734, 176], [13835, 0]]` | **`0.0%` (`0/13835`)** | `0.0412%` / `0.0429%` | `0.6900` / `0.7457` | `0.0480` / `0.0411` |
| 0.5% | `+0.181346` | 0.5028% | `[[426383, 527], [13835, 0]]` | **`0.0%` (`0/13835`)** | `0.1234%` / `0.1283%` | `0.6900` / `0.7457` | `0.0480` / `0.0411` |
| 1.0% | `+0.149699` | 1.0023% | `[[425563, 1347], [13835, 0]]` | **`0.0%` (`0/13835`)** | `0.3155%` / `0.3281%` | `0.6900` / `0.7457` | `0.0480` / `0.0411` |

---

## Table 5: Backend Security, Persistence & Telemetry Ingestion Verification (Phase 13)
*Sources*: [phase13a_final_verification_report.md](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/documentation/research/phase13/phase13a_final_verification_report.md), [phase13c2_1_wazuh_independent_audit.md](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/documentation/research/phase13/phase13c2_1_wazuh_independent_audit.md).

| Verification Suite | Scope & Mode | Result | Source |
|---|---|---|---|
| Complete Backend `pytest` Suite | SQLite isolated DBs, mocked Wazuh Indexer HTTP, offline Suricata/Wazuh NDJSON, RBAC, migration, ML | **`62 passed, 0 failed, 0 skipped`** (`126.75s`) | Phase 13C-2.1 |
| PostgreSQL 19 `network_events` Migration `001` | Live DB (`cybersecurity_agentic_ai`) | `503` rows preserved, 6 columns + 3 indexes verified, idempotent | Phase 13A Gate |
| Suricata & Wazuh Feature Coverage Reporting | `predict_event` on `6/77` (Suricata) and `1/77` (Wazuh) vs `77/77` | `7.79%` & `1.30%` flagged `low_feature_coverage=True`; `100.0%` `None` | Phase 13B-2B.2.1 / 13C-2.1 |
| Live Wazuh Indexer Connectivity | Preflight `.env` & host check | **Stopped at Preflight (`FAIL`)** — no local Wazuh deployment | Phase 13C-3 / 13C-3.1 |
