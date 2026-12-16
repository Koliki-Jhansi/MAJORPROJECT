# Agentic AI-Based Autonomous Cybersecurity Monitoring and Incident Response System

An academic and research-oriented Security Operations Center (SOC) platform that coordinates six specialized autonomous agents using **LangGraph**, **Scikit-learn / XGBoost** intrusion detection models trained on **CICIDS2017** (with optional **UNSW-NB15** evaluation), **FastAPI**, **PostgreSQL**, and a **React + Vite** dashboard.

## Project Status

Currently at **Phase 1: Environment Inspection & Project Structure Setup**.

## Directory Structure

```text
Cybersecurity-Agentic-AI/
├── backend/
│   ├── agents/           # 6 autonomous cybersecurity agents
│   ├── orchestrator/     # LangGraph state & conditional multi-agent workflow
│   ├── ml/               # Preprocessing, training, prediction, and evaluation
│   ├── security/         # MITRE ATT&CK mapping, policies, response simulator
│   ├── database/         # PostgreSQL connection and SQLAlchemy ORM models
│   ├── api/              # FastAPI routers (auth, events, detection, incidents, agents, reports)
│   ├── dataset/          # CICIDS2017 / UNSW-NB15 CSV files & sample alert files
│   ├── trained_models/   # Serialized ML models & scalers (.joblib)
│   ├── services/         # Wazuh, Suricata, and LLM provider integrations
│   ├── tests/            # Automated pytest suite
│   └── requirements.txt  # Backend Python dependencies
├── frontend/
│   └── src/
│       ├── components/   # Reusable SOC UI components
│       ├── pages/        # 13 dashboard & workflow views
│       ├── services/     # Axios API client modules
│       ├── hooks/        # Custom React hooks
│       └── assets/       # Static assets and styles
├── documentation/        # Architecture, methodology, ER diagrams, testing reports
├── .env.example          # Environment configuration template
├── .gitignore            # Git ignore rules
└── README.md             # Project documentation
```

## Planned Development Phases

1. **Phase 1**: Environment inspection and project structure *(Completed)*
2. **Phase 2**: Backend core config and PostgreSQL database schema (`cybersecurity_agentic_ai`) + JWT auth
3. **Phase 3**: CICIDS2017 preprocessing and Random Forest / XGBoost ML pipeline
4. **Phase 4**: Implementation of the 6 independent autonomous agents
5. **Phase 5**: LangGraph multi-agent orchestration with conditional routing
6. **Phase 6**: Policy-enforced incident response simulator and human-in-the-loop approval
7. **Phase 7**: FastAPI REST endpoints and Swagger docs
8. **Phase 8**: React + Vite dark-themed SOC dashboard
9. **Phase 9**: Optional Wazuh, Suricata, and MITRE ATT&CK integrations
10. **Phase 10**: Automated tests and research evaluation / baseline comparison
11. **Phase 11**: Final documentation, diagrams, and end-to-end verification
