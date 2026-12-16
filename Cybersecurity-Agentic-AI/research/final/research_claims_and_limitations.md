# Research Claims and Limitations Classification

This audit classifies every major engineering and scientific claim for the **Agentic AI Cybersecurity Monitoring and Incident Response System** strictly against verified Phase 5–5.3 artifacts and codebase inspection.

---

## 1. Claim Classification Matrix

| # | Claim | Classification | Evidence / Justification |
| --- | --- | --- | --- |
| 1 | Frozen XGBoost model achieves `99.84%` accuracy (`0.998361` weighted F1, `0.896985` macro F1, `0.000752` FPR) on the `40,000`-flow CICIDS2017 random split (and `99.8449%` / `0.897022` macro F1 on the `39,962`-row deduplicated split). | **Supported by measured evidence** | Verified directly in `phase5_all_experiments.json` and `phase5_1_audit_results.json` (`active_model.joblib` SHA-256 `80249007...`). |
| 2 | Model performance degrades sharply on minority web attacks (`Web Attack - XSS` F1 = `0.3158`, `support = 11` in Phase 5; F1 = `0.3565`, `support = 611` in Phase 5.2). | **Supported by measured evidence** | Directly measured in `phase5_all_experiments.json` and `phase5_2_results.json`. |
| 3 | Closed-set supervised XGBoost trained on CICIDS2017 fails to generalize across unseen capture days (`0.13%–28.17%` binary unseen-attack recall; `13.36%` Thursday benign FPR). | **Supported by measured evidence** | Directly measured across all 5 LODO folds (`2,830,743` test rows) in `phase5_3_results.json`. |
| 4 | Refined `RiskAssessmentAgent` awards `0.0` points for suggested MITRE tags, `0.0` history points for isolated single events, and raises `0` exceptions on `NaN`/missing inputs (`n = 10`). | **Supported by measured evidence** | Measured in `phase5_all_experiments.json` (`Exp 3`) and `test_investigation_and_risk_refinement.py`. |
| 5 | RBAC, protected-IP blocking (`127.0.0.1`, `::1`, `0.0.0.0`), allowlist enforcement, HITL approval audit trails, and simulation-only execution (`is_actual_containment = False`) are enforced. | **Supported by measured evidence & implementation inspection** | `12/12` checks passed in `Exp 4`, `68` backend tests passed, and code inspected in `policies.py`, `response_simulator.py`, and `incidents.py`. |
| 6 | Six-agent LangGraph pipeline separates benign (`2` agents) vs. malicious (`6` agents) flows cleanly and completes in `31.41 ms` median (`252.09 ms` cold-start) on local SQLite (`n = 20`). | **Partially supported** | Measured on local SQLite with `llm_provider = "none"` (`n = 20`); **not** generalizable to concurrent PostgreSQL load or external LLM latency. |
| 7 | `ThreatInvestigationAgent` separates observed, historical, inferred, suggested MITRE, and unavailable evidence (`12/12`) without fabricating external threat intelligence. | **Partially supported** | Structural schema separation and non-fabrication are verified (`Exp 2`), but real-world SOC factual accuracy and LLM narrative quality were not tested. |
| 8 | Offline Suricata EVE JSON and Wazuh NDJSON uploads normalize valid records and isolate malformed lines without crashing. | **Partially supported** | Verified via offline NDJSON uploads and mocked Indexer tests (`test_phase4_end_to_end_validation.py`, `test_suricata_hardening.py`, `test_wazuh_hardening.py`); no live sensor stream tested. |
| 9 | System detects zero-day attacks or generalizes to unseen enterprise networks. | **Not established** | Contradicted by LODO results (`0.13%–28.17%` binary recall) and single-dataset CICIDS2017 scope. |
| 10 | Live Wazuh Indexer polling, live Suricata daemon streaming, and real firewall containment work in production. | **Not established** | No live Wazuh/Suricata deployment exists in this environment, and response actions are strictly simulated. |
| 11 | Investigation reports and UI workflows improve SOC analyst speed or accuracy. | **Not established** | No human-subject analyst user study has been conducted. |

---

## 2. Additional Experiments Needed for Stronger Claims

1. **Cross-Dataset Generalization Evaluation:** Train/evaluate on an external multi-day IDS corpus (e.g., CICIDS2018 or UNSW-NB15) to decouple day-to-day drift from attack-family novelty.
2. **Temporal & Session-Level Feature Engineering:** Evaluate sliding-window / host-level flow aggregation on `Web Attack - XSS`, `FTP-Patator`, and `SSH-Patator`.
3. **Live Lab Sensor Evaluation:** Connect a real Wazuh Indexer + Suricata instance in an isolated lab network to measure end-to-end streaming ingestion, latency, and PostgreSQL concurrency.
4. **Controlled SOC Analyst User Study:** Evaluate investigation narratives, separated evidence panels, and HITL approval ergonomics with human analysts.
5. **Related Work Citation Verification:** Manually verify and fill the `[TODO-REF-*]` placeholders in `agentic_ai_cybersecurity_ieee_paper.md` prior to submission.
