# Research Paper Outline: Agentic AI-Based Autonomous Cybersecurity Monitoring and Incident Response System

1. **Abstract**
   - *Evidence*: Problem (alert fatigue, closed-set ML limits), 6-agent LangGraph architecture, `99.84%` in-distribution accuracy, `0.0231%` unseen-day benign FPR, honest `0.1446%` unseen-attack recall finding, and `62`-test verified implementation.
   - *Supporting Files*: `phase13d_overall_research_readiness_audit.md`, `research_evidence_matrix.md`.
2. **Introduction**
   - *Evidence*: Limitations of standalone signature IDS and opaque single-shot ML classifiers; motivation for human-supervised agentic SOC orchestration and provenance-aware telemetry.
   - *Supporting Files*: `phase12a_feasibility_report.md`, `phase13b1_telemetry_ingestion_readiness.md`.
3. **Related Work**
   - *Evidence*: CICIDS2017 ML intrusion detection, zero-day/open-set limits in tabular NIDS, multi-agent LLM/LangGraph SOC orchestration, and Suricata/Wazuh telemetry fusion. *(External literature citations to be compiled by authors; do not fabricate citations.)*
4. **Research Problem and Objectives**
   - *Evidence*: Formalize known-signature accuracy vs. unseen-day benign stability vs. unseen attack-family generalization, plus safe human-in-the-loop response.
   - *Supporting Files*: `phase10b_results.json`, `phase11b_results.json`, `phase12b_results.json`.
5. **Proposed System Architecture**
   - *Evidence*: 6-agent LangGraph `StateGraph` (`NetworkMonitoringAgent`, `ThreatDetectionAgent`, `ThreatInvestigationAgent`, `RiskAssessmentAgent`, `IncidentResponseAgent`, `ReportingLearningAgent`), benign short-circuiting, RBAC, `event_persistence.py`, `suricata_service.py`, `wazuh_service.py`, and `network_events` schema.
   - *Supporting Files*: `backend/orchestrator/workflow.py`, `backend/agents/*.py`, `backend/services/*.py`, `backend/database/models.py`.
6. **Methodology**
   - *Evidence*: Leak-free `(X, y)` deduplication, 80/20 stratified split, per-fold 5-fold CV, exact `X_train` hash exclusion, `BENIGN`-only `IsolationForest` validation quantile calibration, canonical SHA-256 `event_uid`, and feature-coverage transparency (`predict.py`).
   - *Supporting Files*: `backend/ml/preprocessing.py`, `backend/ml/train_model.py`, `backend/ml/predict.py`, `phase10b_unseen_day.py`, `phase11b_unseen_attack.py`, `phase12b_isolation_forest.py`.
7. **Dataset and Experimental Setup**
   - *Evidence*: CICIDS2017 8-day CSV distributions (`2,830,743` raw → `2,520,798` cleaned), Monday-excluded (Phase 10B), Tuesday-excluded (Phases 11B & 12B), `62`-test backend suite, and PostgreSQL 19 (`503` rows).
   - *Supporting Files*: `backend/dataset/prepared/preparation_report.json`, `phase11c_reproducibility_audit.md`, `phase13a_final_verification_report.md`.
8. **Results and Evaluation**
   - *Evidence*:
     - In-distribution 15-class XGBoost (`99.84%` acc, `0.8970` macro F1) + Phase 8E day-level metrics.
     - Strict unseen-day benign FPR (`0.0231%` vs `0.0053%` active).
     - Unseen attack-family recall (`0.1446%` XGBoost; `0.0%` Isolation Forest at `0.1%`–`1.0%` FPR; `ROC-AUC = 0.6900` / `0.7457` unique).
     - Workflow & security verification (`62/62` pytest passing, `6/77` & `1/77` coverage warnings, RBAC & ground-truth protection).
   - *Supporting Files*: `latest_evaluation.json`, `phase8e_results.json`, `phase10b_results.json`, `phase11b_results.json`, `phase12b_results.json`, `phase13c2_1_wazuh_independent_audit.md`.
9. **Discussion**
   - *Evidence*: Why closed-set XGBoost and global single-flow `IsolationForest` fail on low-rate `FTP-Patator`/`SSH-Patator` (heavy-tailed `BENIGN` outliers vs. repeated burst signatures); why provenance separation (`timestamp_is_explicit`, `label_provenance`, `feature_coverage_percentage`) prevents silent research invalidity.
   - *Supporting Files*: `phase12b_experiment_report.md`, `phase12c_temporal_feature_audit.md`, `phase13b2b2_1_independent_audit.md`.
10. **Limitations**
    - *Evidence*: All 6 explicit limitations documented in `research_claims_and_limitations.md`.
11. **Conclusion and Future Work**
    - *Evidence*: Ready for known-signature Agentic SOC deployment/simulation; future work on multi-day live Suricata+Wazuh lab capture and causal `[t - W, t]` session-level feature engineering.
    - *Supporting Files*: `phase12f_live_telemetry_architecture.md`, `phase12g_telemetry_implementation_readiness.md`, `phase13c3_1_wazuh_deployment_availability.md`.
12. **References**
    - *Evidence*: CICIDS2017 dataset paper (Sharafaldin et al., 2018), XGBoost (Chen & Guestrin, 2016), Isolation Forest (Liu et al., 2008), MITRE ATT&CK, Suricata, Wazuh, and LangGraph documentation *(to be formatted by authors)*.
