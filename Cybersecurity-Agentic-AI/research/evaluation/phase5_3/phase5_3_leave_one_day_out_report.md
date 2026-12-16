# Phase 5.3 — Leave-One-Capture-Day-Out (LODO) Generalization Study

**Reproducible Script:** [run_phase5_3_lodo.py](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/research/evaluation/phase5_3/run_phase5_3_lodo.py)  
**Raw Measured Results:** [phase5_3_results.json](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/research/evaluation/phase5_3/phase5_3_results.json)  
**Summary Plot:** [phase5_3_lodo_summary.svg](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/research/evaluation/phase5_3/plots/phase5_3_lodo_summary.svg)  
**Per-Day Confusion Matrix Plots:** [Monday](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/research/evaluation/phase5_3/plots/phase5_3_cm_monday.svg), [Tuesday](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/research/evaluation/phase5_3/plots/phase5_3_cm_tuesday.svg), [Wednesday](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/research/evaluation/phase5_3/plots/phase5_3_cm_wednesday.svg), [Thursday](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/research/evaluation/phase5_3/plots/phase5_3_cm_thursday.svg), [Friday](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/research/evaluation/phase5_3/plots/phase5_3_cm_friday.svg)  
**Frozen Production Model (Untouched) SHA-256:** `80249007AD4D7AB6A78584CE3E5E615A7DA2DB9B39E761C3F7F7226779BAB8DE`

All 5 folds trained **independent, research-only** `XGBClassifier` models (`n_estimators=200`, `max_depth=6`, `random_state=42`, `tree_method="hist"`) with preprocessing (`SimpleImputer`, `StandardScaler`, `LabelEncoder`) fitted **exclusively** on the 4 training days. `active_model.joblib`, original CSV datasets, Phase 5 / 5.1 / 5.2 results, and PostgreSQL 19 records were never modified.

---

## 1. CICIDS2017 Five-Day Grouping & Memory/Batching Plan

The 8 CSV files (`2,830,743` total raw rows, `77` numeric features after dropping `Label` and `Fwd Header Length.1`) map to 5 capture days:
1. **Monday (`529,918` rows):** `Monday-WorkingHours.pcap_ISCX.csv` (`BENIGN`: 529,918)
2. **Tuesday (`445,909` rows):** `Tuesday-WorkingHours.pcap_ISCX.csv` (`BENIGN`: 432,074; `FTP-Patator`: 7,938; `SSH-Patator`: 5,897)
3. **Wednesday (`692,703` rows):** `Wednesday-workingHours.pcap_ISCX.csv` (`BENIGN`: 440,031; `DoS Hulk`: 231,073; `DoS GoldenEye`: 10,293; `DoS slowloris`: 5,796; `DoS Slowhttptest`: 5,499; `Heartbleed`: 11)
4. **Thursday (`458,968` rows):** `Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv` (`170,366`) + `Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv` (`288,602`) (`BENIGN`: 456,752; `Web Attack - Brute Force`: 1,507; `Web Attack - XSS`: 652; `Web Attack - Sql Injection`: 21; `Infiltration`: 36)
5. **Friday (`703,245` rows):** `Friday-WorkingHours-Morning.pcap_ISCX.csv` (`191,033`) + `Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv` (`286,467`) + `Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv` (`225,745`) (`BENIGN`: 414,322; `PortScan`: 158,930; `DDoS`: 128,027; `Bot`: 1,966)

- **Memory & Batching:** On an 8 GiB RAM host, each training fold used `load_csv_datasets_stratified(..., max_rows=200000, chunk_size=50000, random_state=42)` (~61 MB float32 training matrix), and each held-out day was evaluated in `100,000`-row chunks across **100% of held-out day rows**.

---

## 2. Five-Fold Leave-One-Capture-Day-Out Results

Because CICIDS2017 attack families are disjoint across Tuesday, Wednesday, Thursday, and Friday, each attack-day fold's held-out attack classes are **completely absent from its 4-day training set** (yielding `0.0` exact-class F1 on those unseen classes). We therefore report both **exact multi-class metrics** and **binary malicious-vs-benign attack recall** (fraction of held-out attack flows predicted as *any* non-`BENIGN` class).

| Held-Out Day | Train / Test Rows | Train (s) / Inf (ms) | Accuracy | Weighted F1 | Macro F1 (Test Classes) | `BENIGN` FPR | Binary Unseen-Attack Recall |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **Monday** | `200,000` / `529,918` | `224.91s` / `14,558.06` | `0.999662` | `0.999831` | `0.999831` (`BENIGN` only) | `0.000338` (`179 / 529,918`) | N/A (`0` attacks) |
| **Tuesday** | `200,000` / `445,909` | `182.25s` / `13,841.85` | `0.967536` | `0.953005` | `0.327840` | `0.001484` (`641 / 432,074`) | `0.1301%` (`18 / 13,835`) |
| **Wednesday** | `200,000` / `692,703` | `141.19s` / `12,520.81` | `0.635160` | `0.494309` | `0.129691` | `0.000123` (`54 / 440,031`) | `0.7322%` (`1,850 / 252,672`) |
| **Thursday** | `200,000` / `458,968` | `150.46s` / `8,544.03` | `0.862265` | `0.921576` | `0.185210` | **`0.133552`** (`61,000 / 456,752`) | `0.3610%` (`8 / 2,216`) |
| **Friday** | `200,000` / `703,245` | `155.17s` / `14,501.61` | `0.589055` | `0.471102` | `0.199905` | `0.000174` (`72 / 414,322`) | `28.1660%` (`81,378 / 288,923`) |

### Absent Classes Explicitly Documented
- **Monday held out:** Absent from train: `[]`. Absent from test: all 14 attack classes (`BENIGN`-only test day).
- **Tuesday held out:** Absent from train: `['FTP-Patator', 'SSH-Patator']`. Absent from test: all other 12 attack classes.
- **Wednesday held out:** Absent from train: `['DoS GoldenEye', 'DoS Hulk', 'DoS Slowhttptest', 'DoS slowloris', 'Heartbleed']`. Absent from test: all other 9 attack classes.
- **Thursday held out:** Absent from train: `['Infiltration', 'Web Attack - Brute Force', 'Web Attack - Sql Injection', 'Web Attack - XSS']`. Absent from test: all other 10 attack classes.
- **Friday held out:** Absent from train: `['Bot', 'DDoS', 'PortScan']`. Absent from test: all other 11 attack classes.

Full 15-class confusion matrices and per-class precision/recall/F1 for every fold are stored in [phase5_3_results.json](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/research/evaluation/phase5_3/phase5_3_results.json).

---

## 3. Protocol Comparison: Phase 5 vs. Phase 5.2 vs. Phase 5.3

| Protocol | Model Evaluated | Split / Scope | Accuracy | Macro F1 | `BENIGN` FPR | Unseen-Attack Capability |
| --- | --- | --- | --- | --- | --- | --- |
| **Phase 5 (Random Split)** | Frozen `active_model.joblib` | `80/20` random row split (`n=40,000`, all days mixed) | `99.84%` | `0.8970` | `0.000752` | Not tested (all classes in train) |
| **Phase 5.2 (Seen-Day Disjoint)** | Frozen `active_model.joblib` | Non-training rows per day (`n=2,647,555`, all days seen in train) | `99.52%–99.98%` | `0.3565` XSS F1 (Thu AM) | `0.000151–0.003612` | Not tested (all days in train) |
| **Phase 5.3 (True LODO)** | 5 independent LODO XGBoost models | 4 days train (`200k`), 1 unseen day test (`n=445k–703k`) | `58.91%–99.97%` | `0.1297–0.3278` (attack days) | `0.000123–0.133552` | **`0.13%–28.17%`** binary recall |

---

## 4. Reproducibility Metadata

- **Command Executed:**
  `cd backend; .\venv\Scripts\python.exe ..\research\evaluation\phase5_3\run_phase5_3_lodo.py`
- **Environment:** Python `3.14.7`, Windows `11-10.0.26300-SP0`, 8 logical CPUs, `random_state = 42`.
- **Dataset SHA-256 Hashes:** Recorded for all 8 `MachineLearningCVE/*.csv` files in [phase5_3_results.json](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/research/evaluation/phase5_3/phase5_3_results.json).

---

## 5. Honest Assessment of Cross-Day Generalization & Limitations

1. **Cross-Day Generalization:** Closed-set supervised XGBoost trained on CICIDS2017 **does NOT generalize across unseen capture days or unseen attack families**. When an attack family appears only on the held-out day, binary malicious-vs-benign detection collapses to `0.13%` (Tuesday Patator), `0.36%` (Thursday Web/Infiltration), `0.73%` (Wednesday DoS/Heartbleed), and `28.17%` (Friday Bot/PortScan/DDoS, aided only by partial volumetric overlap with Wednesday DoS).
2. **Benign Drift (`Thursday FPR = 13.36%`):** Holding out Thursday caused `61,000 / 456,752` benign Thursday flows to be misclassified as attacks, demonstrating severe day-to-day benign traffic shift in CICIDS2017.
3. **Minority-Class & Dataset Limitations:** Because CICIDS2017 segregates attack types by capture day, true cross-day evaluation of known attack families is impossible without multi-day occurrences of each attack family or an additional dataset (e.g., CICIDS2018 / UNSW-NB15).
