# Cross-Dataset Compatibility Audit Report

**Datasets Audited:** CICIDS2017 (local), UNSW-NB15 (not present locally), TON_IoT (not present locally).

---

## 1. Local Dataset Availability

| Dataset | Status in Workspace | Action Taken |
| --- | --- | --- |
| **CICIDS2017** (`cicids2017_prepared.csv` + 8 `MachineLearningCVE/*.csv`) | **Available** (`2,520,798` prepared rows; `2,830,743` raw rows; 77 numerical flow features + `Label`) | Audited and used for Phase 1, Phase 2 capture-day transfer, Phase 3, and Phase 4 |
| **UNSW-NB15** | **Not present locally** (no automatic download performed per safety rules) | Schema & semantic compatibility audited; native/cross-dataset experiments marked **Not Executed** |
| **TON_IoT** | **Not present locally** (no automatic download performed per safety rules) | Schema & semantic compatibility audited; native/cross-dataset experiments marked **Not Executed** |

---

## 2. Schema & Semantic Feature Compatibility

The frozen production model (`active_model.joblib`) requires **exactly 77 CICFlowMeter numerical features**. Incompatible schemas cannot be passed directly into the 77-feature model without invalid median-imputation artifacts.

| Semantic Concept | CICIDS2017 (77 Features) | UNSW-NB15 (49 Features) | TON_IoT Network (44+ Features) | Compatibility |
| --- | --- | --- | --- | --- |
| Flow duration | `Flow Duration` ($\mu$s) | `dur` (s) | `duration` (s) | Unit conversion ($\times 10^6$) required |
| Forward / backward packets | `Total Fwd Packets`, `Total Backward Packets` | `spkts`, `dpkts` | `src_pkts`, `dst_pkts` | Direct semantic match |
| Forward / backward bytes | `Total Length of Fwd Packets`, `Total Length of Bwd Packets` | `sbytes`, `dbytes` | `src_bytes`, `dst_bytes` | Direct semantic match |
| Flow packet / byte rate | `Flow Packets/s`, `Flow Bytes/s` | `rate`, `sload`, `dload` | Derived from `pkts`/`bytes`/`duration` | Partial / unit-dependent |
| Destination port / protocol | `Destination Port` (numerical); protocol absent from 77 features | `dsport`, `proto` (categorical) | `dst_port`, `proto` (categorical) | Partial (`proto` not in 77 features) |
| Inter-arrival times (IAT), TCP flags, bulk/subflow, Init_Win_bytes | 50+ CICFlowMeter-specific stats | Only coarse `sinpkt`, `dinpkt`, `tcprtt` | Absent in Zeek conn summary | **Incompatible (>65% missing)** |

### Label-Mapping Compatibility
- **CICIDS2017 (15 classes):** `BENIGN`, `Bot`, `DDoS`, `DoS GoldenEye`, `DoS Hulk`, `DoS Slowhttptest`, `DoS slowloris`, `FTP-Patator`, `Heartbleed`, `Infiltration`, `PortScan`, `SSH-Patator`, `Web Attack - Brute Force`, `Web Attack - Sql Injection`, `Web Attack - XSS`.
- **UNSW-NB15 (10 classes):** `Normal`, `Fuzzers`, `Analysis`, `Backdoors`, `DoS`, `Exploits`, `Generic`, `Reconnaissance`, `Shellcode`, `Worms` — requires coarse binary (`Normal` vs `Attack`) or family-level mapping (`Reconnaissance` $\leftrightarrow$ `PortScan`, `DoS` $\leftrightarrow$ `DoS`).
- **TON_IoT (10 classes):** `normal`, `backdoor`, `ddos`, `dos`, `injection`, `mitm`, `password`, `ransomware`, `scanning`, `xss` — requires coarse binary or family-level mapping (`scanning` $\leftrightarrow$ `PortScan`, `password` $\leftrightarrow$ `Patator`/`Brute Force`).

### Conclusion
Direct transfer of the 77-feature CICIDS2017 model to UNSW-NB15 or TON_IoT is **not valid** without retraining on a reduced common feature intersection ($\approx 10$–$14$ features) and obtaining the external datasets. No fabricated cross-dataset scores are reported.
