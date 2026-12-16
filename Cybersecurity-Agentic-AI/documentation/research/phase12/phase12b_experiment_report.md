# Phase 12B – Controlled BENIGN-Only Isolation Forest Unseen Attack Detection Report

## 1. Objective & Configuration

Evaluated an isolated `BENIGN`-only `IsolationForest` sidecar trained on the 7 non-Tuesday CICIDS2017 CSVs and tested on unseen Tuesday traffic (`BENIGN`, `FTP-Patator`, `SSH-Patator`) alongside the frozen Phase 11B 13-class XGBoost classifier.

- **Script**: [phase12b_isolation_forest.py](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/documentation/research/phase12/phase12b_isolation_forest.py)
- **Config / Results**: [phase12b_config.json](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/documentation/research/phase12/phase12b_config.json), [phase12b_results.json](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/documentation/research/phase12/phase12b_results.json)
- **Isolated Model Artifact**: [isolation_forest_phase12b.joblib](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/trained_models/experiments/phase12b/isolation_forest_phase12b.joblib)
- **IsolationForest Parameters**: `n_estimators=200`, `max_samples=256`, `contamination='auto'`, `max_features=1.0`, `bootstrap=False`, `n_jobs=2`, `random_state=42`
- **Preprocessing**: `SimpleImputer(strategy='median')` + `StandardScaler()` fitted exclusively on the `BENIGN`-only 7-day training split (`77` features).
- **Score Orientation**: `anomaly_score = -decision_function(X)` (higher score = more anomalous). Anomaly scores are uncalibrated isolation scores, not probabilities.

---

## 2. Dataset, Split & Tuesday Filtering

- **7-Day Sample**: `200,000` stratified rows → `190,488` cleaned after `(X, y)` deduplication → `152,390` train / `38,098` validation (`random_state=42`).
- **BENIGN-Only Partitions**:
  - `IF` Training (`BENIGN`-only): **`120,123` rows** (`120,123` unique hashes)
  - `IF` Validation (`BENIGN`-only, separate from training): **`30,031` rows**
- **Tuesday Filtering**:
  - Raw Tuesday rows: `445,909`
  - Excluded matching `IF` `X_train`: `5,154` (`BENIGN`: `5,154`, `FTP-Patator`: `0`, `SSH-Patator`: `0`)
  - Excluded matching Phase 11B `XGB` `X_train`: `5,164` (`BENIGN`: `5,164`, `FTP-Patator`: `0`, `SSH-Patator`: `0`)
  - Union excluded (shared evaluation set): **`5,164`**
  - **Eligible Tuesday Rows**: **`440,745`** (`BENIGN`: `426,910`; `FTP-Patator`: `7,938`; `SSH-Patator`: `5,897`)
  - **Unique Eligible Tuesday Rows**: **`419,760`** (`BENIGN`: `410,608`; `FTP-Patator`: `5,933`; `SSH-Patator`: `3,219`; `20,985` internal duplicates)

---

## 3. Threshold Calibration on 7-Day BENIGN Validation (`30,031` Rows)

| Target Val FPR | Quantile | Score Threshold (`>`) | Actual Val FPR | Flagged / `30,031` | Ties at Threshold |
|---:|---:|---:|---:|---:|---:|
| 0.1% (`0.001`) | 0.999 | `+0.215145` | `0.1032%` (`0.001032`) | 31 | 0 |
| 0.5% (`0.005`) | 0.995 | `+0.181346` | `0.5028%` (`0.005028`) | 151 | 0 |
| 1.0% (`0.010`) | 0.990 | `+0.149699` | `1.0023%` (`0.010023`) | 301 | 0 |

*(Note: Actual validation FPR differs slightly from target `0.1%/0.5%/1.0%` solely because `30,031 * q` is non-integer: `30.031 -> 31`, `150.155 -> 151`, `300.31 -> 301`.)*

---

## 4. Tuesday Evaluation & Score Distributions

### Anomaly Score Distributions (`anomaly_score = -decision_function(X)`)
- **All Eligible (`440,745`)**:
  - `BENIGN` (`426,910`): `mean=-0.1315`, `median=-0.1571`, `p95=+0.0351`, `p99=+0.1170`, `max=+0.2594`
  - `FTP-Patator` (`7,938`): `mean=-0.1232`, `median=-0.1176`, `p95=-0.1157`, `p99=-0.0655`, `max=-0.0353`
  - `SSH-Patator` (`5,897`): `mean=-0.1168`, `median=-0.1090`, `p95=-0.0720`, `p99=-0.0687`, `max=-0.0200`
- **Threshold-Free Ranking**:
  - All Eligible: **ROC-AUC = `0.689966`**, **PR-AUC = `0.047993`**
  - Unique Eligible: **ROC-AUC = `0.745739`**, **PR-AUC = `0.041051`**

### Comparison Against Frozen Phase 11B XGBoost (All Eligible `440,745` / Unique Eligible `419,760`)

| Model / Threshold | CM `[[TN, FP], [FN, TP]]` (All) | FTP Recall (All / Uniq) | SSH Recall (All / Uniq) | Combined Recall (All / Uniq) | BENIGN FPR (All / Uniq) | Specificity (All / Uniq) | Precision (All / Uniq) | F1 (All / Uniq) |
|---|---|---|---|---|---|---|---|---|
| **Phase 11B XGBoost** | `[[426603, 307], [13815, 20]]` | `0.0126%` / `0.0169%` | `0.3222%` / `0.5902%` | `0.1446%` / `0.2185%` | `0.0719%` / `0.0502%` | `99.9281%` / `99.9498%` | `0.0612` / `0.0885` | `0.0028` / `0.0043` |
| **IF @ 0.1% Val FPR** | `[[426734, 176], [13835, 0]]` | `0.0%` / `0.0%` | `0.0%` / `0.0%` | `0.0%` / `0.0%` | `0.0412%` / `0.0429%` | `99.9588%` / `99.9571%` | `0.0` / `0.0` | `0.0` / `0.0` |
| **IF @ 0.5% Val FPR** | `[[426383, 527], [13835, 0]]` | `0.0%` / `0.0%` | `0.0%` / `0.0%` | `0.0%` / `0.0%` | `0.1234%` / `0.1283%` | `99.8766%` / `99.8717%` | `0.0` / `0.0` | `0.0` / `0.0` |
| **IF @ 1.0% Val FPR** | `[[425563, 1347], [13835, 0]]` | `0.0%` / `0.0%` | `0.0%` / `0.0%` | `0.0%` / `0.0%` | `0.3155%` / `0.3281%` | `99.6845%` / `99.6719%` | `0.0` / `0.0` | `0.0` / `0.0` |
| **Hybrid (XGB OR IF@0.1%)** | `[[426427, 483], [13815, 20]]` | `0.0126%` / `0.0169%` | `0.3222%` / `0.5902%` | `0.1446%` / `0.2185%` | `0.1131%` / `0.0930%` | `99.8869%` / `99.9070%` | `0.0398` / `0.0498` | `0.0028` / `0.0042` |
| **Hybrid (XGB OR IF@0.5%)** | `[[426076, 834], [13815, 20]]` | `0.0126%` / `0.0169%` | `0.3222%` / `0.5902%` | `0.1446%` / `0.2185%` | `0.1954%` / `0.1785%` | `99.8046%` / `99.8215%` | `0.0234` / `0.0266` | `0.0027` / `0.0040` |
| **Hybrid (XGB OR IF@1.0%)** | `[[425257, 1653], [13815, 20]]` | `0.0126%` / `0.0169%` | `0.3222%` / `0.5902%` | `0.1446%` / `0.2185%` | `0.3872%` / `0.3780%` | `99.6128%` / `99.6220%` | `0.0120` / `0.0127` | `0.0026` / `0.0037` |

- **Attacks Detected by IF Missed by XGBoost**: **`0`** at all three thresholds (`0.1%`, `0.5%`, `1.0%`).
- **Additional `BENIGN` False Positives (Advisory Review)**: `+176`, `+527`, and `+1,346` (hybrid) / `+1,347` (IF alone) on all eligible rows.

---

## 5. Runtime & Resource Metrics

- **IF Training Time (`120,123` rows)**: `5.3437 s`
- **IF Validation Scoring (`30,031` rows)**: `0.3451 s`
- **IF Model Load Time**: `0.1706 s` (vs XGBoost load `0.2526 s`)
- **IF Tuesday Inference (`440,745` rows)**: `5.0944 s` (`0.011559 ms/row`, vs XGBoost `11.7289 s`)
- **Peak Traced Python Memory**: `2637.57 MB` (includes full Tuesday CSV + hash structures in RAM)
- **IF Artifact Size**: `1,426,466 bytes` (`1.36 MB`)

---

## 6. Integrity & Scientific Conclusions

- **Integrity**: Production `active_model.joblib`, `latest_evaluation.json`, all 8 CSVs, Phase 11B artifacts, and PostgreSQL `ModelTrainingHistory` (`7` rows) are 100% unchanged.
- **Why Isolation Forest Failed to Detect Patator at `0.1%`–`1.0%` FPR**: While `FTP-Patator` and `SSH-Patator` have slightly higher *median* anomaly scores (`-0.1176` and `-0.1090`) than `BENIGN` (`-0.1571`)—producing moderate ROC-AUC (`0.6900` all / `0.7457` unique)—their **maximum** anomaly scores (`-0.0353` and `-0.0200`) fall well below the calibrated `BENIGN` outlier thresholds (`+0.1497` to `+0.2151`). Heavy-tailed `BENIGN` flows dominate the extreme outlier tail, leaving `0%` recall for low-rate brute-force Patator flows at operationally viable FPRs.
- **Conclusion**: `BENIGN`-only global `IsolationForest` on `77` single-flow features is **not sufficient** to detect unseen `FTP-Patator` or `SSH-Patator` brute-force attacks and provides **zero hybrid recall gain** over Phase 11B XGBoost. Detecting slow/low-volume brute-force attacks likely requires **session/time-window aggregation features** (e.g., failed connection bursts per `(src_ip, dst_ip, dst_port)`), rather than single-flow global isolation.
