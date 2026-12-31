# ML Prediction Validation Audit — All 1,480 Processed Network Events

**Audit Mode:** Strictly read-only inspection of PostgreSQL (`network_events`, `detection_results`) and the frozen XGBoost model (`active_model.joblib`). No model retraining, classification edits, or database mutations were performed.

## 1. Executive Verdict

- **Total `NetworkEvent` records audited:** `1,480` (100% `status = 'processed'`, included exactly once).
- **Events with trusted ground-truth labels:** `0 / 1,480` (`ground_truth_label = None` and `label_provenance = None` for all `1,480` rows).
- **Ground-truth accuracy / confusion matrix verdict:** **Accuracy, precision, recall, macro F1, weighted F1, benign false-positive rate, malicious false-negative rate, and misclassified event IDs CANNOT be established** from the stored database records, because no original ground-truth labels or trusted label provenance are stored on these `1,480` events. By security design (`NetworkMonitoringAgent.validate_label_metadata(..., allow_verified=False)`), external CSV/API/Suricata ingestion strips caller-supplied `Label` columns so untrusted inputs cannot masquerade as verified ground truth.

## 2. Dataset & Provenance Breakdown

| Metric | Observed Count | Notes |
| --- | ---: | --- |
| Total `NetworkEvent` rows | 1,480 | All have `status = 'processed'` |
| Events with >1 `DetectionResult` | 0 | Exactly 1 `DetectionResult` per event |
| `source_type = 'csv'` | 1,372 | Uploaded CSV flow records |
| `source_type = 'api'` | 106 | Direct API ingested records |
| `source_type = 'suricata'` | 2 | Suricata EVE records |
| `ground_truth_label` populated | 0 | `{None: 1480}` |
| `label_provenance` populated | 0 | `{None: 1480}` |

## 3. Stored XGBoost Prediction Distribution (Not Ground Truth)

> [!IMPORTANT]
> The counts below reflect **stored XGBoost model predictions** (`detection_results`), **not** verified ground-truth labels.

| Predicted Label | `is_malicious` | Count | Share (%) |
| --- | --- | ---: | ---: |
| `BENIGN` | `False` | 1,279 | 86.42% |
| `PortScan` | `True` | 166 | 11.22% |
| `DDoS` | `True` | 21 | 1.42% |
| `SSH-Patator` | `True` | 7 | 0.47% |
| `Web Attack - Brute Force` | `True` | 6 | 0.41% |
| `Bot` | `True` | 1 | 0.07% |
| **Total** | — | **1,480** | **100.00%** |

## 4. Feature Coverage Integrity

| Coverage Bucket | Event Count | Notes |
| --- | ---: | --- |
| `100% (77/77)` | 1,475 | Full CICIDS2017 feature vector |
| `50% – 99.9%` | 3 | Partial telemetry |
| `< 50% (low coverage)` | 2 | Low-coverage Suricata/partial telemetry |

## 5. Duplicate & Repeated-Import Audit

- **Duplicate `event_uid`s:** `0` (`1,480` distinct `event_uid` values).
- **Duplicate `raw_features` vectors:** `1,216` unique feature vectors out of `1,480` events — **`264` repeated feature-vector rows** across **`251` duplicate-feature groups** (largest group size: `4`; sample duplicate ID pairs: `[7, 208]`, `[8, 209]`, `[9, 210]`, `[10, 211]`, `[11, 212]`). These represent identical flow-feature vectors ingested across separate timestamps, ports, or import sessions.

## 6. Metrics & Confusion Matrix Status

| Metric | Value | Reason |
| --- | --- | --- |
| Accuracy / Precision / Recall / Macro F1 / Weighted F1 | **Unavailable (Cannot Establish)** | `0 / 1,480` events have trusted `ground_truth_label` |
| Confusion Matrix & Per-Class Performance | **Unavailable (Cannot Establish)** | No ground-truth labels in `network_events` |
| Benign FPR & Malicious FNR | **Unavailable (Cannot Establish)** | No ground-truth labels in `network_events` |
| Misclassified Event IDs | **Unavailable (Cannot Establish)** | Cannot compare predictions against missing ground truth |

## 7. Recommendations (Read-Only)

1. To evaluate accuracy on uploaded datasets in an isolated research audit, compare predictions against the original labeled CSV rows **offline** in a separate evaluation script without writing caller-supplied `Label` values into production `ground_truth_label`.
2. Keep `allow_verified=False` in production ingestion so external uploads cannot spoof ground-truth provenance.
