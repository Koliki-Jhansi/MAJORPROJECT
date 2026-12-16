# Phase 8 Research Evaluation Archive

**Methodology Classification:** Day-level evaluation with exact training-row exclusion.

## Model & Artifact Information
- **Active Model Name:** `cicids2017_xgb_200k_clean`
- **Algorithm:** `xgboost` (`77` numeric features ordered `Destination Port` through `Idle Min`, `15` target classes)
- **Model Artifact:** `backend/trained_models/active_model.joblib`
- **Training Source Dataset:** `backend/dataset/prepared/cicids2017_prepared.csv` (`200,000` stratified sample: `160,000` train / `40,000` holdout test, `random_state=42`)

## Evaluated Day-Level Datasets
Located under `backend/dataset/MachineLearningCVE/`:
- `Monday-WorkingHours.pcap_ISCX.csv` (`BENIGN` only)
- `Tuesday-WorkingHours.pcap_ISCX.csv` (`BENIGN`, `FTP-Patator`, `SSH-Patator`)
- `Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv` (`BENIGN`, `PortScan`)

## Evaluation & Training-Row Exclusion Procedure
1. Reconstructed the exact `200,000`-row stratified sample (`load_csv_datasets_stratified`, `random_state=42`) and `80/20` split (`preprocess_dataset`, `test_size=0.2`, `random_state=42`), verifying exact `train_support`, `test_support`, `imputer.statistics_`, `scaler.mean_`, and holdout metrics (`accuracy = 0.9984`, `macro_f1 = 0.896985`).
2. Computed `float64` feature+label hashes (`pd.util.hash_pandas_object(..., index=False)`) for all `160,000` training rows (`unique_train_hashes = 160,000`).
3. For each day CSV, normalized headers/labels (`normalize_cicids_label`), coerced `±Inf` to `NaN`, deduplicated exact within-day duplicates, and excluded **only** exact matches against the `160,000` training hashes (retaining the `40,000` holdout test rows).
4. Transformed the remaining rows with the frozen `SimpleImputer(strategy='median')` and `StandardScaler()` and scored with `active_model.joblib`.

## Verified Day-Level Metrics

| Capture Day | Raw Rows | Within-Day Exact Dups Removed | Exact `X_train` Matches Excluded | Retained `X_test` Matches | Evaluated Rows | Accuracy | Weighted F1 | Macro F1 (GT Classes) | Binary Malicious Recall | FPR | FNR |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **Monday** | 529,918 | 26,935 | 31,836 | 8,007 | **471,147** | 99.9741% | 99.9871% | 99.9871% | N/A | 0.0259% | N/A |
| **Tuesday** | 445,909 | 24,065 | 26,751 | 6,663 | **395,093** | 99.9752% | 99.9833% | 99.8492% | 99.6150% | 0.0160% | 0.3850% |
| **Friday-PortScan** | 286,467 | 72,353 | 13,604 | 3,366 | **200,510** | 99.8808% | 99.9331% | 99.9350% | 99.9659% | 0.1291% | 0.0341% |

### Per-Class Metrics (Present Ground-Truth Classes)
- **Monday (`BENIGN`):** Precision `100.0000%`, Recall `99.9741%`, F1 `99.9871%`, Support `471,147` (`122` false positives).
- **Tuesday:**
  - `BENIGN`: Precision `99.9915%`, Recall `99.9840%`, F1 `99.9877%`, Support `386,521` (`62` false positives).
  - `FTP-Patator`: Precision `100.0000%`, Recall `99.5861%`, F1 `99.7926%`, Support `5,557` (`20` predicted `BENIGN`).
  - `SSH-Patator`: Precision `99.9667%`, Recall `99.5688%`, F1 `99.7674%`, Support `3,015` (`13` predicted `BENIGN`).
- **Friday-PortScan:**
  - `BENIGN`: Precision `99.9749%`, Recall `99.8709%`, F1 `99.9229%`, Support `115,445` (`149` false positives).
  - `PortScan`: Precision `100.0000%`, Recall `99.8942%`, F1 `99.9471%`, Support `85,065` (`29` predicted `BENIGN`).

## Software Environment Versions
- **Python:** `3.14.7`
- **NumPy:** `2.5.2`
- **Pandas:** `3.0.5`
- **scikit-learn:** `1.9.0`
- **XGBoost:** `3.4.1`
- **joblib:** `1.5.3`

## Limitations
- **Same-Session & Near-Duplicate Correlation Risk:** Because `cicids2017_xgb_200k_clean` was trained on a `200,000`-row stratified sample drawn across all 8 capture days (`cicids2017_prepared.csv`), excluding exact `X_train` matches does not eliminate near-duplicate or same-session temporal correlations. These results represent day-level evaluation with exact training-row exclusion rather than strict unseen-day generalization.
- **Macro F1 Scope:** `macro_f1_present_gt_classes` is computed over the ground-truth classes present on each day; false-positive predictions into other classes are reflected in `Accuracy`, `FPR`, and `confusion_matrix`.

## Archived Artifacts & SHA-256 Checksums
- `phase8e_eval.py` — SHA-256: `C32EBCBD3675AE75D633B978F8C4645DF2665DD722570182866D06403283F227`
- `phase8e_results.json` — SHA-256: `8780B5D2DA99BCF69012829B9E08440E6C9A208FE3732714457FC325E6DD8238`
