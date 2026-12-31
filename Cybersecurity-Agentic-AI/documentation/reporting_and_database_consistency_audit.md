# Reporting and Database Consistency Audit

**Audit Mode:** Strictly read-only inspection of PostgreSQL 19 and backend APIs (`get_dashboard_stats`, `get_events_summary`, `list_classified_threats`), plus automated reliability/consistency tests on isolated SQLite. No records were modified, deleted, or fabricated.

---

## 1. Event Consistency

| Metric | Observed Count | Status |
| --- | ---: | --- |
| Total `NetworkEvent` records | 1,480 | PASS |
| Processed (`status = 'processed'`) | 1,480 | PASS |
| Benign classifications | 1,279 | PASS |
| Malicious predictions | 201 | PASS |
| Unevaluated / Failed events | 0 / 0 | PASS |
| Duplicate `event_uid`s | 0 | PASS |

*(Note: As recorded in prior audits, `264` rows share identical `raw_features` vectors across separate `event_uid`s/sessions.)*

---

## 2. Incident Consistency

| Metric | Observed Count | Status |
| --- | ---: | --- |
| Total `Incident` records | 201 | PASS |
| Unique `incident_uid`s | 201 | PASS |
| Duplicate incidents for same `event_id` | 0 | PASS |
| Orphaned incidents (missing `NetworkEvent`) | 0 | PASS |

---

## 3. Six-Agent Execution Consistency

| Metric | Observed Count | Notes |
| --- | ---: | --- |
| Total `AgentExecutionLog` rows | 3,788 | — |
| Malicious events with `!= 6` logs | 0 | All `201` malicious events have `6` logs |
| Benign events with downstream logs | 0 | All `1,279` benign events have `2` logs only |
| **Orphaned logs (`event_id IS NULL`)** | **24** | **Discrepancy:** Legacy logs with `event_id = NULL` (`ON DELETE SET NULL`) |

---

## 4. Risk & Report Synchronization

| Check | Mismatches | Notes |
| --- | ---: | --- |
| `Incident.severity` vs `RiskAssessment.risk_level` | 0 | `201 / 201` match |
| `Incident.report_json["risk_assessment"]["risk_score"]` vs `RiskAssessment.risk_score` | 0 | `201 / 201` match |
| Inline `RiskAssessmentAgent` recalculation (with `prior_malicious_count=0` in audit loop) | 16 | Events `#485–489` etc. differ by `8.0` pts (`4` prior malicious detections in valid-IP history) |

---

## 5. Response & Audit Consistency

- **`RESPONSE_SIMULATION_MODE`:** `True` (`202 / 202` `ResponseAction` rows have `simulation_mode = True`).
- **`ApprovalAuditLog` records:** `185` rows persisted.
- **Legacy Status Discrepancy:** `4` older `Incident` rows retain legacy `status = 'contained'` (while `183` are `'simulated_response'` and `14` are `'pending_approval'`), even though their `ResponseAction` rows are `simulation_mode = True`.

---

## 6. Cross-Endpoint Dashboard & Summary Consistency

| Endpoint | Total Events | Malicious | Benign | Severity Counts |
| --- | ---: | ---: | ---: | --- |
| `GET /api/dashboard/stats` | 1,480 | 201 | 1,279 | — |
| `GET /api/events/summary` | 1,480 | 201 | 1,279 | — |
| `GET /api/ml/threats` | 1,480 | 201 | — | Critical: 19, High: 8, Medium: 173, Low: 1 (`sum = 201`) |

---

## 7. Automated Reliability & Persistence Tests

- `pytest tests/test_dashboard_stats_accuracy.py tests/test_reports_feedback_and_lifecycle.py tests/test_event_persistence_hardening.py -v`: **`8 passed, 0 failed, 0 skipped`** in 17.88s (isolated in-memory SQLite).
