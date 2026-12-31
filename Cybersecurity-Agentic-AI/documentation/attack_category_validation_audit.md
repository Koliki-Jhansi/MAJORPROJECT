# Attack-Category Validation Audit

**Audit Mode:** Strictly read-only inspection of PostgreSQL (`network_events`, `detection_results`, `investigations`, `risk_assessments`) and the held-out evaluation of the frozen XGBoost model (`cicids2017_xgb_200k_clean`). No model retraining or database mutations were performed.

---

## 1. Production PostgreSQL Events (`1,480` Processed Events)

- **Trusted Ground-Truth Availability:** `0 / 1,480` events have `ground_truth_label` or trusted `label_provenance` (`{None: 1480}`). Consequently, **actual-vs-predicted accuracy, per-class confusion matrix, and misclassified event IDs cannot be computed for the `1,480` PostgreSQL rows** without fabricating ground truth.
- **Stored Prediction Distribution & Sample Event IDs:**

| Predicted Category | Stored Count | Sample Event IDs | Severity Range | Policy Consistency (`40 / 65 / 85`) |
| --- | ---: | --- | --- | --- |
| `BENIGN` | 1,279 | `1304, 1406, 1106, 513` | `None` (no threat severity) | Consistent (`0` risk/incident rows) |
| `PortScan` | 166 | `1313, 1314, 1315, 1316, 1317, 1487` | `Medium` (`61.51/100` on `#1487`) | `0` mismatches |
| `DDoS` | 21 | `434, 435, 436, 437, 438, 1109` | `High` (`77.75/100` on `#1109`) | `0` mismatches |
| `SSH-Patator` | 7 | `456, 457, 458, 507, 508, 510` | `Medium` (`62.95/100` on `#510`) | `0` mismatches |
| `Web Attack - Brute Force` | 6 | `447, 450, 498, 501, 1309, 1312` | `Medium` (`61.25/100` on `#1312`) | `0` mismatches |
| `Bot` | 1 | `661` | `Medium` (`60.14/100` on `#661`) | `0` mismatches |
| `DoS` / `FTP-Patator` / `Infiltration` / `Heartbleed` / `Web Attack - XSS` / `Web Attack - Sql Injection` | 0 | — | — | Not present in PG19 uploads |

- **Investigation, Risk & Severity Completeness (`201` malicious detections):**
  - Missing `Investigation` records: **`0`**
  - Missing `RiskAssessment` records: **`0`**
  - Severity mismatches against configured thresholds (`Medium >= 40`, `High >= 65`, `Critical >= 85`): **`0`**

---

## 2. Held-Out CICIDS2017 Dataset Evaluation (`40,000` Test Rows)

Source: Active model evaluation (`cicids2017_xgb_200k_clean`) — **Accuracy: `0.9984`**, **Macro F1: `0.8970`**, **Weighted F1: `0.9984`**.

| Class | Precision | Recall | F1-Score | Support | Sample Adequacy |
| --- | ---: | ---: | ---: | ---: | --- |
| `BENIGN` | 0.9993 | 0.9992 | 0.9993 | 33,234 | Adequate |
| `DoS Hulk` | 0.9982 | 0.9985 | 0.9984 | 2,742 | Adequate |
| `DDoS` | 1.0000 | 0.9980 | 0.9990 | 2,031 | Adequate |
| `PortScan` | 0.9883 | 0.9993 | 0.9938 | 1,439 | Adequate |
| `DoS GoldenEye` | 0.9939 | 0.9939 | 0.9939 | 163 | Adequate |
| `FTP-Patator` | 0.9895 | 1.0000 | 0.9947 | 94 | Moderate |
| `DoS slowloris` | 0.9882 | 0.9882 | 0.9882 | 85 | Moderate |
| `DoS Slowhttptest` | 1.0000 | 0.9639 | 0.9816 | 83 | Moderate |
| `SSH-Patator` | 1.0000 | 1.0000 | 1.0000 | 51 | Moderate |
| `Bot` | 0.9200 | 0.7419 | 0.8214 | 31 | Low (`recall = 0.7419`) |
| `Web Attack - Brute Force` | 0.6957 | 0.6957 | 0.6957 | 23 | **Insufficient (`< 30`)** |
| `Web Attack - XSS` | 0.3750 | 0.2727 | 0.3158 | 11 | **Insufficient (`< 30`)** |
| `Infiltration` | 1.0000 | 0.8571 | 0.9231 | 7 | **Insufficient (`< 30`)** |
| `Web Attack - Sql Injection` | 0.7500 | 0.7500 | 0.7500 | 4 | **Insufficient (`< 30`)** |
| `Heartbleed` | 1.0000 | 1.0000 | 1.0000 | 2 | **Insufficient (`< 30`)** |

### Frequently Confused Categories (Off-Diagonal Counts >= 3 in Held-Out Confusion Matrix)
- **`Web Attack - XSS` → `Web Attack - Brute Force`:** `7` (out of `11` XSS samples)
- **`Web Attack - Brute Force` → `Web Attack - XSS`:** `5` (out of `23` Brute Force samples)
- **`BENIGN` → `PortScan`:** `17`
- **`Bot` → `BENIGN`:** `8` (out of `31` Bot samples)
- **`BENIGN` → `DoS Hulk`:** `4`
- **`DDoS` → `BENIGN`:** `4`
- **`DoS Hulk` → `BENIGN`:** `4`

---

## 3. Identified Problems

1. **No Ground-Truth Labels on Uploaded PG19 Events (`0 / 1,480`):** Accuracy and misclassified event IDs cannot be measured on the `1,480` PostgreSQL rows.
2. **Absent Attack Categories in PG19:** `DoS` variants, `FTP-Patator`, `Infiltration`, `Heartbleed`, `Web Attack - XSS`, and `Web Attack - Sql Injection` have `0` events in the current database.
3. **Weak Web Attack & Bot Separation in Held-Out Model:** `Web Attack - XSS` (`F1 = 0.3158`, `support = 11`) and `Web Attack - Brute Force` (`F1 = 0.6957`, `support = 23`) are frequently confused with each other, and `Bot` (`recall = 0.7419`) misses `8/31` samples to `BENIGN`.
4. **Minor Guidance Wording Issues (`threat_guidance.py`):**
   - `Web Attack - Brute Force` (`#1312`) currently matches the general Brute Force template (`Brute-Force Login Attempt — Web Attack - Brute Force`) instead of web-specific guidance.
   - When `source_ip` or `destination_ip` is `"Not Available"`, recommendation steps interpolate `"Not Available"` literally (e.g., `"whether Not Available probed on Not Available"`).
