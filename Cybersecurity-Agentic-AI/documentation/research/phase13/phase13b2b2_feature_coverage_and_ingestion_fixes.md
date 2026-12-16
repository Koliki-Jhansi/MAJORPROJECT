# Phase 13B-2B.2 – Suricata Feature Coverage & Ingestion Reporting Fixes

**Final Verdict:** **`PASS`** (`59 passed, 0 failed, 0 skipped` across complete backend `pytest` suite).

---

## 1. Modified Files

- [predict.py](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/ml/predict.py) — added `total_feature_count`, `populated_feature_count`, `imputed_feature_count`, `feature_coverage_percentage`, `incomplete_feature_coverage`, `low_feature_coverage`, and `feature_coverage_warning` to `predict_event` output.
- [suricata_service.py](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/services/suricata_service.py) — preserved `event_line_numbers` alongside parsed events and enforced `MAX_NDJSON_LINE_BYTES` (`65,536` bytes) per item in JSON `[...]` arrays.
- [events.py](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/api/events.py) — mapped `invalid_or_future_timestamp` rejections back to exact original NDJSON line numbers via `event_line_numbers`.
- [test_suricata_hardening.py](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/tests/test_suricata_hardening.py) — added `test_predict_feature_coverage_6_of_77_and_77_of_77` and `test_ndjson_exact_line_numbers_and_json_array_item_size_limit`.

---

## 2. ML Feature Coverage Calculation & Examples

In `predict_event`, each of the `77` model `feature_columns` is counted as populated iff its parsed value is finite (not missing/`NaN`/`±Inf`), with `imputed_feature_count = total_feature_count - populated_feature_count` and `feature_coverage_percentage = round((populated_feature_count / total_feature_count) * 100.0, 2)`.

- **Suricata `6/77` Example**:
  - `total_feature_count`: `77`, `populated_feature_count`: `6`, `imputed_feature_count`: `71`, `feature_coverage_percentage`: `7.79`
  - `incomplete_feature_coverage`: `true`, `low_feature_coverage`: `true`
  - `feature_coverage_warning`: `"Low feature coverage (6/77, 7.79%): 71 missing features were median-imputed; prediction is not equivalent to full-feature CICIDS2017 inference."`
- **Full CICIDS2017 `77/77` Example**:
  - `total_feature_count`: `77`, `populated_feature_count`: `77`, `imputed_feature_count`: `0`, `feature_coverage_percentage`: `100.0`
  - `incomplete_feature_coverage`: `false`, `low_feature_coverage`: `false`, `feature_coverage_warning`: `null`

---

## 3. NDJSON Line Numbers & JSON-Array Size Validation

- **NDJSON Line Numbers**: Verified with empty line 1, malformed line 2, unsupported `dns` line 3, valid flow line 4, and bad-timestamp line 5 — `record_errors` reported `malformed_json: 2`, `unsupported_event_type: 3`, and `invalid_or_future_timestamp: 5`.
- **JSON-Array Item Size**: Verified an oversized array item (`> 65,536` bytes) is rejected (`line_length_exceeded_count=1`, `record_errors=[{"line_number": 1, "category": "line_too_long"}]`) without rejecting valid item 2 or leaking raw payload contents.

---

## 4. Complete Backend Test Results & Limitations

- **`.\venv\Scripts\python.exe -m pytest -v`**: **`59 passed, 0 failed, 0 skipped`** in `105.72s` (`0:01:45`).
- **Remaining Limitations**: Live Suricata daemon monitoring, Wazuh Indexer `_search`, per-sensor rate limiting, and per-user-to-sensor ACL binding remain out of scope for this phase.
