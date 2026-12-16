# Phase 6 — Model Metadata Discrepancy Investigation

**Inspected Artifacts (Read-Only):**
- `backend/trained_models/active_model.joblib` (`SHA-256: 80249007AD4D7AB6A78584CE3E5E615A7DA2DB9B39E761C3F7F7226779BAB8DE`)
- `backend/trained_models/latest_evaluation.json`
- [train_model.py](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/ml/train_model.py#L145-L158)
- [predict.py](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/ml/predict.py#L65-L72)
- [run_phase5_experiments.py](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/documentation/research/phase5_evaluation/run_phase5_experiments.py#L128-L133)

---

## 1. Observed Discrepancy

In `phase5_all_experiments.json`, `experiment_1_ml_detection.model_name` was recorded as `null`, whereas `backend/trained_models/latest_evaluation.json` reports `"model_name": "cicids2017_xgb_200k_clean"`.

---

## 2. Root-Cause Evidence

1. **Serialization Structure in `train_model.py` (lines 145–158):**  
   `train_model.py` saves `metadata` (containing `"model_name": resolved_name`, `"model_version"`, `"algorithm"`, etc.) **nested inside** `bundle["metadata"]`, and writes the same `metadata` dictionary directly to `latest_evaluation.json`.
2. **Direct Inspection of `active_model.joblib`:**  
   Inspecting `active_model.joblib` confirms top-level keys are `['feature_columns', 'imputer', 'label_encoder', 'metadata', 'model', 'scaler']`, and:
   - `bundle["metadata"]["model_name"] == 'cicids2017_xgb_200k_clean'`
   - `bundle["metadata"]["model_version"] == '20261203T162339Z'`
   - `bundle["metadata"]["algorithm"] == 'xgboost'`
3. **Production Loader (`predict.py` lines 65–72):**  
   `predict_event()` reads `metadata = bundle.get("metadata", {})` and correctly resolves `cicids2017_xgb_200k_clean`.
4. **Cause of `null` in Phase 5 JSON (`run_phase5_experiments.py` line 131):**  
   The Phase 5 evaluation script queried `bundle.get("model_name")` at the top level of the dict instead of `bundle.get("metadata", {}).get("model_name")`, returning `None` (`null` in JSON).

---

## 3. Conclusion & Documentation-Only Recommendation

- **Integrity Verdict:** There is **no corruption or provenance mismatch** in `active_model.joblib` or `latest_evaluation.json`. Both artifacts identify the exact same model (`cicids2017_xgb_200k_clean`, version `20261203T162339Z`).
- **Recommendation (Documentation-Only):** Preserve `active_model.joblib` and `phase5_all_experiments.json` unmodified, and document in research reports that `model_name` resides under `bundle["metadata"]["model_name"]` (`cicids2017_xgb_200k_clean`).
