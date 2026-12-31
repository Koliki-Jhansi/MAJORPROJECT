# API Documentation

Base URL (local development): `http://127.0.0.1:8002`  
Interactive Swagger UI: `http://127.0.0.1:8002/docs`  
Authentication: Bearer JWT (`Authorization: Bearer <token>`) required on all `/api/*` endpoints except `/api/auth/register` and `/api/auth/login`.

---

## 1. Health & Authentication
| Method | Path | Auth | Description |
|---|---|---|---|
| `GET` | `/health` | Public | Backend & PostgreSQL connectivity health check |
| `POST` | `/api/auth/register` | Public | Register a new `analyst` or `admin` user |
| `POST` | `/api/auth/login` | Public | Authenticate credentials and issue JWT |
| `GET` | `/api/auth/me` | Authenticated | Return current authenticated user profile |

## 2. Dashboard
| Method | Path | Auth | Description |
|---|---|---|---|
| `GET` | `/api/dashboard/stats` | Authenticated | Live PostgreSQL KPI counts, attack/severity/risk distributions, timeline, agent statuses, and recent alerts |

## 3. Event Ingestion & Monitoring (`/api/events`)
| Method | Path | Auth | Description |
|---|---|---|---|
| `POST` | `/api/events/ingest` | Ingestion Role | Ingest a single normalized network event |
| `POST` | `/api/events/upload` | Ingestion Role | Upload `.csv` or `.json` (Suricata EVE) up to `200 MB` (`max_rows <= 5000`) |
| `POST` | `/api/events/wazuh/upload` | Ingestion Role | Upload offline Wazuh JSON/NDJSON alert file |
| `POST` | `/api/events/wazuh/fetch` | Ingestion Role | Fetch bounded alerts from configured Wazuh Indexer |
| `GET` | `/api/events` | Authenticated | Paginated network event listing (`limit`, `offset`, filters) |
| `GET` | `/api/events/summary` | Authenticated | Processed, benign, malicious, unevaluated, and failed counts |
| `POST` | `/api/events/evaluate-unevaluated` | Ingestion Role | Batch-evaluate pending eligible events via frozen XGBoost |
| `GET` | `/api/events/{event_id}` | Authenticated | Detailed event record and classification metadata |

## 4. Threat Detection & ML (`/api/ml`)
| Method | Path | Auth | Description |
|---|---|---|---|
| `GET` | `/api/ml/threats` | Authenticated | Paginated classified malicious threat events (`severity`, `attack_category`, `search`) |
| `GET` | `/api/ml/threats/{event_id}` | Authenticated | Detailed threat breakdown for a malicious event |
| `GET` | `/api/ml/evaluation` | Authenticated | Latest persisted model evaluation summary (`latest_evaluation.json`) |
| `GET` | `/api/ml/history` | Authenticated | Versioned model history |
| `GET` | `/api/ml/model-features` | Authenticated | Required 77-feature schema |
| `GET` | `/api/ml/response-guide/{event_id}` | Authenticated | Plain-English response guidance for a classified event |
| `POST` | `/api/ml/response-guide/manual` | Authenticated | Manual 77-feature evaluation and response guide |
| `POST` | `/api/ml/response-guide/manual-csv` | Authenticated | Manual CSV row evaluation and response guide |

## 5. Multi-Agent Orchestrator (`/api/agents`)
| Method | Path | Auth | Description |
|---|---|---|---|
| `POST` | `/api/agents/run` | Ingestion Role | Run 6-agent LangGraph workflow on `raw_event` or `event_id` |
| `POST` | `/api/agents/process-batch` | Ingestion Role | Controlled batch processing (`batch_size <= 50`) |
| `GET` | `/api/agents/status` | Authenticated | Latest per-agent status summary |
| `GET` | `/api/agents/logs` | Authenticated | Agent execution logs |
| `GET` | `/api/agents/events` | Authenticated | Processed events list for event-specific inspection |
| `GET` | `/api/agents/events/{event_id}/execution` | Authenticated | Event-specific 6-agent execution timeline (`Executed` / `Failed` / `Skipped`) |

## 6. Incidents, Approval & Reports (`/api/incidents`, `/api/reports`, `/api/feedback`)
| Method | Path | Auth | Description |
|---|---|---|---|
| `GET` | `/api/incidents` | Authenticated | Paginated incidents list |
| `GET` | `/api/incidents/{incident_id}` | Authenticated | Incident detail with investigation, risk, and response actions |
| `GET` | `/api/incidents/{incident_id}/approval-history` | Authenticated | Immutable `ApprovalAuditLog` history |
| `POST` | `/api/incidents/{incident_id}/review` | Authenticated | Record analyst review |
| `POST` | `/api/incidents/{incident_id}/approve` | **Admin Only** | Approve pending simulated response action |
| `POST` | `/api/incidents/{incident_id}/reject` | **Admin Only** | Reject pending response action |
| `POST` | `/api/incidents/{incident_id}/resolve` | Authenticated | Mark incident resolved |
| `GET` | `/api/reports` | Authenticated | List persisted incident reports |
| `GET` | `/api/reports/{report_id}` | Authenticated | Full report detail (`report_json`) |
| `GET` | `/api/reports/{report_id}/export` | Authenticated | Export report |
