# System Architecture Documentation

## 1. High-Level Stack
- **Frontend:** React + Vite (`frontend/`), served on `http://localhost:5173`, using Axios (`apiClient.js`) with JWT Bearer authentication.
- **Backend:** FastAPI (`backend/main.py`), served on `http://127.0.0.1:8002`, with 9 mounted API routers and Pydantic request/response validation.
- **Orchestration:** LangGraph stateful workflow (`backend/orchestrator/workflow.py`) coordinating 6 specialized agents.
- **ML Engine:** Frozen `XGBClassifier` bundle (`backend/trained_models/active_model.joblib`, `cicids2017_xgb_200k_clean`, version `20261203T162339Z`) using `77` CICIDS2017 flow features and `15` classes.
- **Database:** PostgreSQL `19.0` (port `5433`, database `cybersecurity_agentic_ai`, `11` tables, SQLAlchemy `QueuePool` with `pool_size=5`, `max_overflow=10`, `pool_pre_ping=True`).

---

## 2. Six-Agent LangGraph Execution Paths

```text
Incoming Event (CSV / API / Suricata / Wazuh)
  │
  ▼
[1. MonitoringAgent]  ── validates schema, UTC timestamps, canonical event_uid
  │
  ▼
[2. DetectionAgent]   ── runs 77-feature XGBoost + tracks feature coverage
  │
  ├── BENIGN (and not trusted ids_alert) ──► END (2-agent short-circuit; Agents 3–6 skipped)
  │
  └── Malicious (or trusted label_provenance="ids_alert")
        │
        ▼
      [3. InvestigationAgent] ── separates observed, historical, inferred, MITRE (0 pts), unavailable
        │
        ▼
      [4. RiskAgent]          ── 0–100 score (confidence 0–45 + category 0–35 + valid history 0–20)
        │
        ▼
      [5. ResponseAgent]      ── policy allowlist + IP guardrails + simulation_mode=True
        │
        ▼
      [6. ReportingAgent]     ── persists structured report_json + offline feedback linkage
```

---

## 3. Security & Governance Controls
- **Authentication & RBAC:** `bcrypt` password hashing and HS256 JWT tokens (`backend/services/auth_service.py`). Roles `analyst` and `admin` enforce least privilege; only `admin` can approve or reject high-impact incident response actions.
- **Simulation Guardrails:** `RESPONSE_SIMULATION_MODE=True` (`backend/config.py`). Protected/non-global IP ranges (`127.0.0.0/8`, `10.0.0.0/8`, `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `0.0.0.0`, `::1`, etc.) cannot be targeted for simulated IP blocking and fall back to `notify_admin`.
- **Auditability:** `approval_audit_logs` records reviewer decisions, timestamps, and simulation outcomes (`is_actual_containment = False`).

---

## 4. Known Limitations
1. **Closed-Set ML Generalization:** While in-distribution accuracy is `99.84%` (`89.70%` macro F1), unseen-day attack-family recall drops sharply (`0.1446%` on unseen Tuesday Patator; `0.0%` Isolation Forest recall at `0.1%–1.0%` FPR; `13.36%` Thursday LODO benign FPR). Zero-day detection is **not** claimed.
2. **Telemetry Feature Coverage:** Suricata EVE alerts supply `6/77` (`7.79%`) and Wazuh alerts supply `0–1/77` (`<=1.30%`) CICIDS2017 features, triggering `low_feature_coverage` warnings and hybrid `ids_alert` routing.
3. **No Live Wazuh Cluster / Real Containment:** Wazuh Indexer integration is validated via offline uploads and mocked tests; no live Wazuh deployment or real firewall modification exists.
