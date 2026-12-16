# Phase 12A – Hybrid Anomaly Detection Feasibility Audit

**Status:** Strictly Read-Only Feasibility Audit (no models trained; no production code, datasets, or PostgreSQL records modified).

---

## 1. Research Motivation

In Phase 11B, the 13-class closed-set XGBoost model (`cicids2017_xgb_phase11b_no_tuesday`) achieved `99.80%` accuracy on its 7-day in-distribution holdout, yet detected only **`0.1446%` (`20 / 13,835`)** of eligible unseen `FTP-Patator` and `SSH-Patator` flows on Tuesday (`0.2185%` on unique eligible rows), defaulting `>99.78%` of unseen attack flows to `BENIGN`. This audit evaluates whether an independent anomaly-detection component can complement—without replacing—the existing XGBoost classifier.

---

## 2. Existing Implementation & Integration Points

Inspected files:
- [predict.py](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/ml/predict.py): `predict_event` aligns incoming feature dicts to the `77`-feature schema, runs `imputer.transform`, `scaler.transform`, `model.predict`, and `model.predict_proba`, and outputs `is_malicious` and `confidence`.
- [detection_agent.py](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/agents/detection_agent.py): `ThreatDetectionAgent.run` wraps `predict_event` and sets `should_investigate = bool(prediction["is_malicious"])`.
- [state.py](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/orchestrator/state.py) & [workflow.py](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/orchestrator/workflow.py): `route_after_detection` routes `"investigate"` only when `detection.get("is_malicious")` is true, short-circuiting `BENIGN` predictions directly to `END` (`"benign_end"`).
- [detection.py](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/api/detection.py): Exposes `/api/ml/*` training, preparation, prediction, and evaluation endpoints.
- [preprocessing.py](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/ml/preprocessing.py), [prepare_dataset.py](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/ml/prepare_dataset.py), and `backend/tests/`: Verified `scikit-learn 1.9.0` and `xgboost 3.4.1` are installed in `backend/venv`; `torch` and `tensorflow` are **not** installed.

**Non-Invasive Integration Point**: A sidecar anomaly-detector bundle (stored separately from `active_model.joblib`) can consume the **same** imputed/scaled `77`-feature vector inside `predict_event` / `ThreatDetectionAgent` to emit `anomaly_score`, `is_anomalous`, and `anomaly_threshold`, while preserving XGBoost's supervised prediction unchanged.

---

## 3. Candidate Anomaly Detection Approaches

Detailed structured comparison is recorded in [phase12a_candidate_comparison.json](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/documentation/research/phase12/phase12a_candidate_comparison.json).

1. **Isolation Forest (Recommended Primary)**:
   - Supports `BENIGN`-only training on all `~120,123` 7-day `BENIGN` training rows; scale-invariant tree splits suit `77` mixed-scale CICIDS2017 features; `O(n_estimators * max_samples * log(max_samples))` training and fast inference on `440k` Tuesday rows; native to `scikit-learn 1.9.0`.
   - Risk: Axis-aligned splits may still miss unseen attacks whose flow statistics sit inside dense benign regions, and cross-day benign drift can raise false positives.
2. **One-Class SVM (RBF / `SGDOneClassSVM`)**:
   - `BENIGN`-only training possible, but exact RBF scales `O(N^2–N^3)` (infeasible on `120k` rows without heavy subsampling or Nystroem approximation) and is sensitive to heavy-tailed outliers in `77D`.
3. **Local Outlier Factor (`novelty=True`)**:
   - `BENIGN`-only training possible, but `k`-NN inference against `120k × 77` reference points over `440k` Tuesday rows is `O(N_test * N_train * d)`—prohibitive latency/memory for SOC real-time use and degraded by `77D` distance concentration.
4. **Autoencoder**:
   - Not justified for Phase 12B: neither `torch` nor `tensorflow` is installed in `backend/venv`, adding dependency, training, and tuning complexity before simpler tabular baselines (`Isolation Forest`) are tested.

---

## 4. Proposed Isolated Experiment Design (Phase 12B)

- **Training Pool**: 7 non-Tuesday CSVs (`200,000` stratified sample, 80/20 split, `random_state=42`, same `77`-feature schema as Phase 11B). Train `IsolationForest` on **`BENIGN`-only** rows from the 7-day `X_train` split (`120,123` rows).
- **Zero Tuesday Leakage**: Tuesday is completely excluded from training, imputer/scaler fitting, feature selection, and threshold selection.
- **Validation-Only Threshold Selection**: Split a `BENIGN`-only validation slice from the 7-day training/holdout pool (never Tuesday) and evaluate fixed false-positive-rate quantiles (e.g., `0.1%`, `0.5%`, `1.0%` validation FPR) to select the anomaly-score cutoff before touching Tuesday.
- **Tuesday Evaluation**: Exclude exact `X_train` overlaps (`5,164` `BENIGN` rows), apply transform-only preprocessing, and report separately on **all eligible (`440,745`)** and **unique eligible (`419,760`)** rows:
  - `FTP-Patator` recall, `SSH-Patator` recall, combined unseen-attack recall, `BENIGN` FPR, Specificity, Precision, F1, `2×2` Confusion Matrix, **ROC-AUC** and **PR-AUC** (threshold-free ranking over continuous anomaly scores), runtime/memory, and direct comparison against frozen Phase 11B (`0.1446%` all / `0.2185%` unique recall).
- **Capture-Day Confounding Limitation**: Because `FTP-Patator` and `SSH-Patator` occur exclusively on Tuesday, any recall gain or `BENIGN` FPR increase on Tuesday conflates unseen attack-family novelty with Tuesday capture-day traffic drift.

---

## 5. Hybrid Integration Decision Policy

**Rule: Never automatically classify every anomalous flow as malicious or trigger automated containment.**

| XGBoost Prediction | Anomaly Detector | Hybrid Signal | Workflow Action |
|---|---|---|---|
| `is_malicious=True` | Any | `known_attack` | Existing 6-agent pipeline (`investigation → risk → human-supervised response`). |
| `is_malicious=False` (`BENIGN`) | `is_anomalous=True` | `anomalous_benign` (Uncertain) | Log anomaly score, threshold, and top deviating features in `DetectionResult` / `AgentExecutionLog`; route to **advisory Investigation & Risk Assessment** with `requires_human_review=True` and **auto-containment blocked** (analyst review only). |
| `is_malicious=False` (`BENIGN`) | `is_anomalous=False` | `normal` | Short-circuit at `route_after_detection` (`benign_end`). |

---

## 6. Measurable Research Questions & Risks

- **RQ1**: At a 7-day validation FPR budget of `0.5%`–`1.0%`, what `FTP-Patator` and `SSH-Patator` recall and PR-AUC does `BENIGN`-only `Isolation Forest` achieve compared to Phase 11B (`0.1446%`)?
- **RQ2**: Does combining `XGBoost (known attacks) OR Isolation Forest (anomalous BENIGN)` improve combined unseen-attack recall without exceeding an operationally acceptable Tuesday `BENIGN` FPR (`<= 1%`)?
- **Key Risks**: (1) High Tuesday `BENIGN` FPR from cross-day background drift; (2) stealthy brute-force flows remaining indistinguishable from normal SSH/FTP sessions in `77D` flow aggregates; (3) anomaly detection **cannot** guarantee zero-day detection.
