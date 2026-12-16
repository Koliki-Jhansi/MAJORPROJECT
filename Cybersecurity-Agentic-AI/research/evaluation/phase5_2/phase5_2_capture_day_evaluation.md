# Phase 5.2 — Capture-Day Provenance & Per-Day Evaluation Report

**Frozen Model:** `backend/trained_models/active_model.joblib` (`SHA-256: 80249007AD4D7AB6A78584CE3E5E615A7DA2DB9B39E761C3F7F7226779BAB8DE`, 77 features, 15 classes)  
**Prepared Dataset:** `backend/dataset/prepared/cicids2017_prepared.csv` (`SHA-256: A13EE137AE4EEFCF2FDBC7376BE63CDDD7F0A97F901886DCF8BF22E410A141D9`)  
**Reproducible Script:** [inspect_and_eval_phase5_2.py](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/research/evaluation/phase5_2/inspect_and_eval_phase5_2.py)  
**Raw Results JSON:** [phase5_2_results.json](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/research/evaluation/phase5_2/phase5_2_results.json)  
**Plot:** [phase5_2_per_day_accuracy.svg](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/research/evaluation/phase5_2/plots/phase5_2_per_day_accuracy.svg)

---

## 1. Provenance & Feasibility Verdict

### Capture-Day Inspection (`backend/dataset/MachineLearningCVE/*.csv`)
All 8 source CSV files (`2,830,743` total raw rows) contain `79` columns (`78` numeric features + `Label`). **None** of the 8 `MachineLearningCVE` files contain a `Timestamp`, `Flow ID`, or `Source/Destination IP` column.

| Capture File | Raw Rows | Timestamp / IP Columns | Classes & Row Counts | SHA-256 (Prefix) |
| --- | --- | --- | --- | --- |
| `Monday-WorkingHours.pcap_ISCX.csv` | `529,918` | None | `BENIGN`: 529,918 | `852C4BEB...` |
| `Tuesday-WorkingHours.pcap_ISCX.csv` | `445,909` | None | `BENIGN`: 432,074; `FTP-Patator`: 7,938; `SSH-Patator`: 5,897 | `52B8692A...` |
| `Wednesday-workingHours.pcap_ISCX.csv` | `692,703` | None | `BENIGN`: 440,031; `DoS Hulk`: 231,073; `DoS GoldenEye`: 10,293; `DoS slowloris`: 5,796; `DoS Slowhttptest`: 5,499; `Heartbleed`: 11 | `893C27DC...` |
| `Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv` | `170,366` | None | `BENIGN`: 168,186; `Web Attack - Brute Force`: 1,507; `Web Attack - XSS`: 652; `Web Attack - Sql Injection`: 21 | `D6706621...` |
| `Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv` | `288,602` | None | `BENIGN`: 288,566; `Infiltration`: 36 | `6BCDA385...` |
| `Friday-WorkingHours-Morning.pcap_ISCX.csv` | `191,033` | None | `BENIGN`: 189,067; `Bot`: 1,966 | `53A4C24D...` |
| `Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv` | `286,467` | None | `BENIGN`: 127,537; `PortScan`: 158,930 | `CA1824C5...` |
| `Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv` | `225,745` | None | `BENIGN`: 97,718; `DDoS`: 128,027 | `6FF1580F...` |

### Why a True Unseen-Day Evaluation Is Not Possible for `active_model.joblib`
- Per `backend/trained_models/latest_evaluation.json`, `active_model.joblib` was trained on a `160,000`-row (`80%`) stratified sample drawn from `cicids2017_prepared.csv`, which merges **all 8 capture-day CSVs (Monday–Friday)**.
- Because every capture day (Monday through Friday) contributed training rows to `active_model.joblib`, **zero capture days are unseen** by the frozen model.
- Therefore, **a valid unseen-day generalization evaluation cannot be claimed for `active_model.joblib`** without retraining a leave-one-day-out model (which is prohibited by frozen-model preservation).

---

## 2. Per-Day Non-Training-Row Evaluation (Seen Days, Disjoint Flows)

While no capture day is unseen, we evaluated the frozen model (`imputer`, `scaler`, `label_encoder`, and `model` from `active_model.joblib` without refitting) on all rows in each capture file whose scaled `float32` 77-feature vector does **not** match any row in `X_train` (`159,906` unique `X_train` hashes excluded; `2,647,555` disjoint rows evaluated across the 8 files; `0` unsupported labels).

| Capture File | Evaluated Rows (Excluded) | Accuracy | Weighted F1 | Benign FPR | Inference Time (ms) |
| --- | --- | --- | --- | --- | --- |
| `Monday-WorkingHours` | `494,176` (`35,742`) | `0.999753` | `0.999877` | `0.000247` | `9,768.88` |
| `Tuesday-WorkingHours` | `416,890` (`29,019`) | `0.999417` | `0.999492` | `0.000151` | `8,394.82` |
| `Wednesday-workingHours` | `650,064` (`42,639`) | `0.996710` | `0.996727` | `0.000236` | `153,661.32` |
| `Thursday-Morning-WebAttacks` | `158,980` (`11,386`) | `0.995163` | `0.995118` | `0.000248` | `3,337.58` |
| `Thursday-Afternoon-Infilteration` | `269,972` (`18,630`) | `0.996385` | `0.998187` | `0.003612` | `5,192.74` |
| `Friday-Morning` | `178,393` (`12,640`) | `0.997225` | `0.997173` | `0.000278` | `3,607.37` |
| `Friday-Afternoon-PortScan` | `267,829` (`18,638`) | `0.999100` | `0.999494` | `0.001259` | `5,253.61` |
| `Friday-Afternoon-DDos` | `211,251` (`14,494`) | `0.999299` | `0.999458` | `0.000471` | `4,265.89` |

### Notable Per-Class Findings (Non-Training Rows on Seen Days)
- **`Thursday-Morning-WebAttacks`:** `Web Attack - XSS` (`support = 611`) achieved Precision `0.4269`, Recall `0.3061`, **F1 = `0.3565`**; `Web Attack - Sql Injection` (`support = 4`) achieved Precision `0.0769`, Recall `0.7500`, **F1 = `0.1395`**; `Web Attack - Brute Force` (`support = 1,413`) achieved **F1 = `0.7626`**.
- **`Friday-Morning`:** `Bot` (`support = 1,842`) achieved Precision `0.9950`, Recall `0.7579`, **F1 = `0.8604`**.
- **`Thursday-Afternoon-Infilteration`:** `BENIGN` FPR rose to `0.003612` (`0.3612%`), over `14×` higher than Monday (`0.000247`) or Tuesday (`0.000151`), while `Infiltration` (`support = 7`) had F1 `0.9231`.
- **`Tuesday-WorkingHours`:** `FTP-Patator` (`support = 7,501`) F1 `0.9886` (`R = 0.9775`); `SSH-Patator` (`support = 5,463`) F1 `0.9987` (`R = 0.9976`). (In prior Phase 11B leave-Tuesday-out testing where Tuesday was genuinely unseen, combined Patator recall dropped to `0.1446%`.)

Full confusion matrices and per-class metrics for all 8 files are stored in [phase5_2_results.json](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/research/evaluation/phase5_2/phase5_2_results.json).

---

## 3. Reproducibility Metadata

- **Command Executed:**
  `cd backend; .\venv\Scripts\python.exe ..\research\evaluation\phase5_2\inspect_and_eval_phase5_2.py`
- **Software Versions:** Python `3.14.7`, Windows `11-10.0.26300-SP0`, `random_seed = 42`
- **Feature Pipeline:** Exact `77` ordered `feature_columns` from `active_model.joblib`, using the frozen `imputer`, `scaler`, and `label_encoder` without refitting.

---

## 4. Honest Assessment of Capture-Day Generalization

**Does `active_model.joblib` demonstrate capture-day generalization?** **No.**  
Because `active_model.joblib` was trained on a stratified `200,000`-row split drawn from all 5 capture days (Monday–Friday) combined, per-day testing on the remaining `2.65M` flows only measures **within-day / seen-day** generalization (where high accuracy `99.52%–99.98%` still fails on `Web Attack - XSS` at `0.3565` F1). True capture-day generalization requires dedicated leave-one-day-out training runs (such as the repository's earlier Phase 10B/11B experiments) rather than evaluating the merged-day frozen model.
