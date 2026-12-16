# System Architecture, Verified Claims, and Research Limitations

## 1. Accurate System Architecture Status (Implemented vs. Mocked vs. Live-Validated)

| Subsystem | Implementation Status | Verification Scope |
|---|---|---|
| **6-Agent LangGraph Workflow** (`monitoring` → `detection` → `investigation` → `risk` → `response` → `reporting`) | **Implemented** ([workflow.py](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/orchestrator/workflow.py)) | **Offline/Isolated-DB Tested** (benign short-circuit, malicious 6-agent trace, error sanitization, `AgentExecutionLog`) |
| **CICIDS2017 ML Detection** (`XGBClassifier`, `77` features, `15` classes + feature-coverage metadata) | **Implemented** ([predict.py](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/ml/predict.py)) | **Offline Benchmarked & Audited** (Phases 8, 10, 11, 12, 13B-2B.2) |
| **Suricata EVE JSON/NDJSON Ingestion** (`flow` + `alert`, line-level isolation, canonical `event_uid`, `6/77` coverage warning) | **Implemented** ([suricata_service.py](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/services/suricata_service.py), [events.py](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/api/events.py)) | **Offline File/API Tested** (`test_suricata_hardening.py`; no live Suricata daemon) |
| **Wazuh Indexer (`/_search`) & Offline NDJSON Ingestion** | **Implemented** ([wazuh_service.py](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/services/wazuh_service.py), [events.py](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/api/events.py)) | **Mocked HTTP & Offline Fixture Tested** (`test_wazuh_hardening.py`; **NOT live-validated**) |
| **Risk Assessment & Simulated Incident Response** (human approval for high-risk, `response_simulation_mode=True`, protected-IP guard) | **Implemented** ([risk_agent.py](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/agents/risk_agent.py), [response_agent.py](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/agents/response_agent.py)) | **Unit & Integration Tested** (simulation mode only; no live firewall execution) |
| **PostgreSQL Persistence, Provenance & RBAC** (`network_events` migration `001`, JWT + `require_ingestion_role`, `ground_truth_label` protection) | **Implemented** ([models.py](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/database/models.py), [event_persistence.py](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/backend/services/event_persistence.py)) | **PostgreSQL 19 (`503` rows) + `62` pytest Tests Verified** |

---

## 2. Explicit Research Limitations (Must Be Documented in Paper)

1. **No Verified Zero-Day or Unseen-Attack Detection**: Closed-set XGBoost achieved `0.1446%` recall on unseen Tuesday `FTP-Patator`/`SSH-Patator` (Phase 11B), and `BENIGN`-only `IsolationForest` achieved `0.0%` recall at `0.1%`–`1.0%` validation FPR (Phase 12B).
2. **No Live Wazuh Deployment Validation**: Local environment has no Wazuh installation or Docker (`Phase 13C-3` stopped at preflight; `Phase 13C-3.1`); Indexer integration is verified via mocked HTTP responses and offline fixtures only.
3. **No Live Suricata or Zeek Production Validation**: Suricata is tested via uploaded EVE JSON/NDJSON files; live daemon tailing and Zeek `conn.log` parsing are not implemented.
4. **No Completed Session-Level / Temporal ML Experiments**: `MachineLearningCVE/*.csv` lacks `Source IP`, `Destination IP`, and `Timestamp` (Phases 12C–12D), and current PostgreSQL `network_events` (`503` rows) are 1-day ingestion-timestamped test/CSV records with `100%` null `source_port` (Phase 12E).
5. **CICIDS2017 Structural Coupling & Imbalance**: Every attack class in CICIDS2017 appears in only one capture day, coupling unseen attack-family evaluation with capture-day drift; rare classes (`Heartbleed` 11, `SQLi` 21, `Infiltration` 36) exhibit high split variance.
6. **Incomplete Feature Coverage on Live IDS Payloads**: Suricata EVE populates `6/77` (`7.79%`) and Wazuh populates `1/77` (`1.30%`) CICIDS2017 features, requiring explicit `low_feature_coverage` warnings rather than equating IDS alerts with full-flow ML inference.

---

## 3. Missing Evidence Checklist Before Final Paper Submission

- [ ] **Optional / If Claimed**: Multi-day (`>= 7` days) live Suricata + Wazuh lab capture with verified ground-truth labels (`timestamp_is_explicit=TRUE`) to run Phase 13C-3 Stages A–C and causal `[t - W, t]` temporal-feature experiments.
- [ ] **Recommended Baseline Table**: Run Random Forest on the exact Phase 10B (Monday-excluded) and Phase 11B (Tuesday-excluded) splits if RF vs. XGBoost generalization comparison is included in the paper.
- [ ] **Experimental Section Polish**: Export clean summary tables and confusion-matrix figures from `latest_evaluation.json`, `phase10b_results.json`, `phase11b_results.json`, and `phase12b_results.json`.
