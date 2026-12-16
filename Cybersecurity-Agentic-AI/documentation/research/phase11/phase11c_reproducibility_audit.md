# Phase 11C – Independent Reproducibility and Metric Audit

**Overall Audit Status:** `PASS` (0 discrepancies across training reconstruction, 7-day holdout, 5-fold CV, and Tuesday binary evaluation)

## 1. Inspected Files & Artifacts

- `documentation/research/phase11/phase11b_unseen_attack.py`
- `documentation/research/phase11/phase11b_config.json`
- `documentation/research/phase11/phase11b_results.json`
- `backend/trained_models/experiments/phase11b/latest_evaluation.json`
- `backend/trained_models/experiments/phase11b/cicids2017_xgb_phase11b_no_tuesday_20261205T094734Z.joblib`
- All 8 CSVs in `backend/dataset/MachineLearningCVE/`

## 2. Independent Training & Preprocessing Verification

- **Source Isolation**: Confirmed exactly 7 non-Tuesday CSVs were sampled (`max_rows=200000`, `random_state=42`); Tuesday was excluded from training, preprocessing fitting, feature selection, and tuning.
- **Label Encoder**: Confirmed exactly 13 classes (`FTP-Patator` and `SSH-Patator` completely absent).
- **Split & Deduplication Reconciliation**: Authoritative `(X, y)` deduplication and 80/20 stratified split reproduced `200,000` raw → `9,512` duplicates removed → `190,488` cleaned → `152,390` train / `38,098` holdout (`0` diff).
- **Transformer Isolation**: `SimpleImputer.statistics_` and `StandardScaler.mean_` fitted exclusively on the reconstructed 152,390-row training split matched the saved Phase 11B `.joblib` bundle (`np.allclose(..., rtol=1e-6, atol=1e-6) == True`).
- **5-Fold Cross-Validation**: Confirmed `run_stratified_cross_validation` fits preprocessing independently inside each training fold, and recalculated fold means/stds matched `phase11b_results.json` to 6 decimal places.

## 3. Independent 7-Day Holdout Audit (`38,098` Samples)

| Metric | Independent | Reported | Diff |
|---|---:|---:|---:|
| Accuracy | 0.998005 | 0.998005 | 0.0 |
| Weighted Precision | 0.997903 | 0.997903 | 0.0 |
| Weighted Recall | 0.998005 | 0.998005 | 0.0 |
| Weighted F1 | 0.997937 | 0.997937 | 0.0 |
| Macro F1 | 0.852170 | 0.852170 | 0.0 |
| 13×13 Confusion Matrix | Exact match | Exact match | 0 |

## 4. Independent Tuesday Evaluation Audit

### Filtering & Exclusions
- Raw Tuesday rows: `445,909` (`0` diff)
- Exact `X_train` matches excluded: `5,164` (`BENIGN`: `5,164`; `FTP-Patator`: `0`; `SSH-Patator`: `0`; `0` diff)
- Eligible rows: `440,745` (`0` diff)
- Unique eligible rows: `419,760` (`20,985` internal duplicates; `0` diff)

### Binary `ATTACK` vs. `BENIGN` Metrics (`[[TN, FP], [FN, TP]]`)

| Metric | All Eligible (`440,745`) | Unique Eligible (`419,760`) | Diff vs. Phase 11B |
|---|---:|---:|---:|
| Confusion Matrix `[[TN, FP], [FN, TP]]` | `[[426603, 307], [13815, 20]]` | `[[410402, 206], [9132, 20]]` | Exact match |
| `FTP-Patator` Recall | `0.000126` (`1 / 7,938`) | `0.000169` (`1 / 5,933`) | `0.0` |
| `SSH-Patator` Recall | `0.003222` (`19 / 5,897`) | `0.005902` (`19 / 3,219`) | `0.0` |
| Combined Unseen-Attack Recall | `0.001446` (`20 / 13,835`) | `0.002185` (`20 / 9,152`) | `0.0` |
| `BENIGN` FPR | `0.000719` (`307 / 426,910`) | `0.000502` (`206 / 410,608`) | `0.0` |
| `BENIGN` Specificity | `0.999281` | `0.999498` | `0.0` |
| Binary Precision / Recall / F1 | `0.061162` / `0.001446` / `0.002824` | `0.088496` / `0.002185` / `0.004265` | `0.0` |

Predicted attack breakdowns verified identically: `FTP-Patator` (`Web Attack  XSS`: `1`, `BENIGN`: `7,937` / `5,932`); `SSH-Patator` (`PortScan`: `17`, `DoS Hulk`: `2`, `BENIGN`: `5,878` / `3,200`); `BENIGN` FP (`307` / `206`).

## 5. Integrity Verification

- `backend/trained_models/active_model.joblib`: `80249007AD4D7AB6A78584CE3E5E615A7DA2DB9B39E761C3F7F7226779BAB8DE` (unchanged)
- `backend/trained_models/latest_evaluation.json`: `1C0CC6AC2D7F742FE3D28FB756E5461E3C639E46803C58385A11FEF85F4D1538` (unchanged)
- All 8 `MachineLearningCVE/*.csv` SHA-256 checksums: unchanged.
- PostgreSQL `ModelTrainingHistory` row count: `7` (unchanged; other PostgreSQL tables were not queried).
- Experimental artifacts remain isolated in `backend/trained_models/experiments/phase11b/`.

## 6. Reproducibility Limitations

1. Capture-day drift and attack-family novelty are coupled on Tuesday.
2. Closed-set supervised XGBoost classifies >99.78% of unseen Patator flows as `BENIGN`; this experiment does not establish universal zero-day detection.
3. Exact-row hash exclusion does not remove near-duplicate or session-level similarity across days.
4. Raw CSV `Web Attack` labels retain `U+FFFD` when loaded without `normalize_cicids_label`.
