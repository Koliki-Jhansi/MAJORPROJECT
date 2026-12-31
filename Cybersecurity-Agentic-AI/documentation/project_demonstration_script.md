# Academic Project Demonstration Script

**System:** Agentic AI-Based Autonomous Cybersecurity Monitoring and Incident Response System  
**Environment:** FastAPI (`http://127.0.0.1:8002`), React + Vite (`http://localhost:5173`), PostgreSQL `19.0` (port `5433`), `RESPONSE_SIMULATION_MODE=True`.

> **Screenshot Note:** Live browser screenshots were not captured during this session because Chrome remote debugging (`DevToolsActivePort`) was not enabled on the host. All record IDs, counts, and timings below are real values observed directly in PostgreSQL 19 and backend/frontend execution outputs.

---

## Step 1: Problem & Objectives
- **Problem:** Standalone ML intrusion detectors output opaque labels without evidence provenance, inflate risk scores with unconfirmed heuristics, and risk unsafe automated containment.
- **Objective:** Demonstrate a six-agent LangGraph SOC pipeline that separates observed telemetry from ML/heuristic inferences, bounds risk scoring, and enforces RBAC-audited simulation-only response.

## Step 2: Application Architecture
- Walk through the 6-agent graph (`MonitoringAgent` → `DetectionAgent` → `InvestigationAgent` → `RiskAgent` → `ResponseAgent` → `ReportingAgent`) in [architecture.md](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/documentation/architecture.md).
- Point out the topbar badge **`Simulation Mode Active`** (`RESPONSE_SIMULATION_MODE=True`) and the **Overview** KPI cards backed by `GET /api/dashboard/stats` (`1,480` total events, `201` malicious, `1,279` benign, `19` Critical, `8` High-Risk incidents).

## Step 3: CSV Upload & Validation
- Open **Network Monitoring** (`/monitoring`), upload a CICIDS2017-compatible `.csv` file (validated up to `200 MB` / `5,000` rows per upload).
- Explain `event_uid` deduplication and how `evaluate-unevaluated` checks all `77` required ML features before running `active_model.joblib`.

## Step 4: BENIGN Event & Two-Agent Short-Circuit (Real Record: Event `#1406`)
- Open **Agent Orchestrator** (`/orchestrator`) and select **Event `#1406`** (`event_uid: 9ee81b5bcc007d7648f22e02646ea7de`).
- Show that `DetectionAgent` predicted **`BENIGN`** (confidence `0.668`), so only **`2 of 6`** agents executed (`MonitoringAgent`: `0.717 ms`, `DetectionAgent`: `14.978 ms`), and Agents 3–6 were **`Skipped`** with no incident created.

## Step 5: Malicious Event & Six-Agent Trace (Real Record: Event `#1487` / Incident `#205`)
- Select **Event `#1487`** (`event_uid: cb3de1a2092c8c7c78acada48ff07e33`) in **Agent Orchestrator**.
- Show all **6 agents** executed in sequence:
  - `MonitoringAgent` (`0.308 ms`) → `DetectionAgent` (`10.425 ms`) → `InvestigationAgent` (`5.099 ms`) → `RiskAgent` (`0.13 ms`) → `ResponseAgent` (`0.16 ms`) → `ReportingAgent` (`0.1 ms`).

## Step 6: XGBoost Prediction & Confidence
- In **Threat Detection** (`/detections`), inspect Event `#1487`: frozen 77-feature `XGBClassifier` (`cicids2017_xgb_200k_clean`) predicted **`PortScan`** (`Port Scanning`) with **`96.7%`** (`0.967`) confidence.

## Step 7: Investigation Findings & Risk Calculation
- Show how `InvestigationAgent` separates observed network evidence, validated database history, inferred findings, unconfirmed category-based MITRE ATT&CK suggestions (`0.0` risk points), and unavailable metadata (missing IPs reported honestly as `Not Available` / `Unavailable`).
- Show `RiskAgent` scoring breakdown (`Medium` severity for Incident `#205` / `INC-B7EA5583`).

## Step 8: Recommended Response & Simulation Status
- Open **Incidents & Response** (`/incidents`) for Event `#1487` (or Incident `#205` `INC-B7EA5583`):
  - Recommended action: `notify_admin` (`approval_status: auto_approved`, `incident.status: simulated_response`, `simulation_mode: True`).
  - Emphasize that High/Critical `simulate_block_ip` actions remain `pending` until an authenticated `admin` approves them, and `is_actual_containment = False` at all times.

## Step 9: Incident Reports & Audit Records
- Open **Reports & Feedback** (`/reports`) to inspect persisted `report_json` records, risk rationale, `ApprovalAuditLog` (`1` audit entry linked to Incident `#205`), and offline analyst feedback submission (`retraining_triggered = False`).

## Step 10: Security Controls & System Limitations
- Summarize RBAC (`analyst` vs. `admin`), JWT authentication, SQLAlchemy parameterized queries, protected IP blocking guardrails, and honest ML generalization limits (`99.84%` in-distribution accuracy vs. `0.1446%` unseen Tuesday Patator recall and `0.0%` Isolation Forest recall; no live Wazuh cluster or real containment).
