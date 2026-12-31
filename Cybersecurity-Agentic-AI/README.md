# Agentic AI-Based Autonomous Cybersecurity Monitoring and Incident Response System

An academic and research-oriented Security Operations Center (SOC) platform combining a **six-agent LangGraph workflow**, a frozen **77-feature, 15-class XGBoost** intrusion detection model (`active_model.joblib`, `cicids2017_xgb_200k_clean`) trained on **CICIDS2017**, **FastAPI**, **PostgreSQL 19**, and a **React + Vite** dashboard.

> **Safety Notice:** `RESPONSE_SIMULATION_MODE=True` is enforced by default. The system **never** modifies host firewall rules, performs real network containment, or executes live OS isolation. All response actions are simulated and gated by role-based access control (RBAC) and administrator approval audit logs.

---

## Architecture Overview

1. **Network Monitoring Agent (`MonitoringAgent`):** Normalizes CSV, API, Suricata EVE JSON, and Wazuh offline NDJSON telemetry with deterministic `event_uid` generation and UTC timestamp validation.
2. **Threat Detection Agent (`ThreatDetectionAgent`):** Runs the frozen 77-feature XGBoost model (`active_model.joblib`), tracks feature coverage (`low_feature_coverage` on partial telemetry), and short-circuits `BENIGN` predictions after 2 agents.
3. **Threat Investigation Agent (`ThreatInvestigationAgent`):** Correlates validated `source_ip` history in PostgreSQL and separates observed telemetry, historical patterns, inferred findings, unconfirmed category-based MITRE ATT&CK suggestions (`0.0` risk points), and unavailable evidence.
4. **Risk Assessment Agent (`RiskAgent`):** Computes a `0–100` score from ML confidence (`0–45`), attack category weight (`0–35`), and validated repeat-source history (`0–20`).
5. **Incident Response Agent (`ResponseAgent`):** Selects policy-bounded simulated actions (`alert`, `notify_admin`, `simulate_block_ip`), enforces protected/non-global IP guardrails, and requires admin approval for high-impact actions.
6. **Reporting & Learning Agent (`ReportingAgent`):** Persists structured incident reports and stores offline analyst feedback verdicts (`retraining_triggered = False`).

---

## Setup & Execution

### Prerequisites
- Python `3.14` (virtual environment at `backend/venv`)
- Node.js & npm (for `frontend/`)
- PostgreSQL `19` (configured on port `5433`, database `cybersecurity_agentic_ai`)

### 1. Backend (FastAPI on port `8002`)
```powershell
cd backend
.\venv\Scripts\python.exe -m uvicorn main:app --host 127.0.0.1 --port 8002 --reload
```
- Swagger UI: `http://127.0.0.1:8002/docs`
- Health check: `GET http://127.0.0.1:8002/health`

### 2. Frontend (React + Vite on port `5173`)
```powershell
cd frontend
npm install
npm run dev
```
- Application URL: `http://localhost:5173`

### 3. Verification & Tests
```powershell
# Backend full test suite (runs on isolated SQLite fixtures)
cd backend
.\venv\Scripts\python.exe -m pytest -q

# Frontend unit tests & production build
cd ..\frontend
node --test src/utils/manualTextAnalyzer.test.mjs
npm run build
```

---

## Key Documentation & Research Artifacts
- Architecture: [architecture.md](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/documentation/architecture.md)
- API Reference: [api_documentation.md](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/documentation/api_documentation.md)
- Demonstration Script: [project_demonstration_script.md](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/documentation/project_demonstration_script.md)
- Performance Assessment: [performance_and_scalability_assessment.md](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/documentation/performance_and_scalability_assessment.md)
- UI & Usability Audit: [ui_usability_consistency_audit.md](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/documentation/ui_usability_consistency_audit.md)
- IEEE Working Manuscript: [final_ieee_manuscript_reviewed.md](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/research/final/phase6/final_ieee_manuscript_reviewed.md)
