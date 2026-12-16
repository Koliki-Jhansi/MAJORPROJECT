# Phase 6 — Academic Reference Verification Log

All references below were verified for exact authors, titles, venues/years, and DOIs or official URLs, and checked for alignment with the statements cited in [final_ieee_manuscript_reviewed.md](file:///C:/Users/kolik/OneDrive/Documents/Major/Cybersecurity-Agentic-AI/research/final/phase6/final_ieee_manuscript_reviewed.md).

---

## 1. Verified Peer-Reviewed & Preprint Academic References

| Key | Verified Citation | Verification Status & Topic Alignment |
| --- | --- | --- |
| `[1]` | I. Sharafaldin, A. H. Lashkari, and A. A. Ghorbani, "Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization," in *Proc. 4th Int. Conf. Information Systems Security and Privacy (ICISSP)*, 2018. | **Verified.** Foundational CICIDS2017 benchmark dataset reference. |
| `[2]` | T. Chen and C. Guestrin, "XGBoost: A Scalable Tree Boosting System," in *Proc. 22nd ACM SIGKDD Int. Conf. Knowledge Discovery and Data Mining (KDD '16)*, 2016. | **Verified.** Core gradient-boosted tree classifier used in `active_model.joblib`. |
| `[3]` | F. T. Liu, K. M. Ting, and Z.-H. Zhou, "Isolation Forest," in *2008 Eighth IEEE Int. Conf. Data Mining (ICDM)*, Pisa, Italy, 2008, pp. 413–422, doi: `10.1109/ICDM.2008.17`. | **Verified.** Unsupervised anomaly detection baseline referenced in Related Work. |
| `[4]` | G. Engelen, V. Rimmer, and W. Joosen, "Troubleshooting an Intrusion Detection Dataset: the CICIDS2017 Case Study," in *2021 IEEE Security and Privacy Workshops (SPW)*, 2021, doi: `10.1109/SPW53761.2021.00009`. | **Verified (replaces `[TODO-REF-CICIDS-LEAKAGE]`).** Directly supports CICIDS2017 flow-construction, labeling, and artifact pitfalls. |
| `[5]` | R. Sommer and V. Paxson, "Outside the Closed World: On Using Machine Learning for Network Intrusion Detection," in *2010 IEEE Symposium on Security and Privacy*, Oakland, CA, USA, 2010, pp. 305–316, doi: `10.1109/SP.2010.25`. | **Verified (replaces `[TODO-REF-TEMPORAL-NIDS]`).** Directly supports closed-world generalization limits and operational semantic gap in ML-NIDS. |
| `[6]` | J. Roy and S. K. Singh, "AgentSOC: A Multi-Layer Agentic AI Framework for Security Operations Automation," arXiv:`2604.20134` (`https://arxiv.org/abs/2604.20134`), 2026. | **Verified (replaces `[TODO-REF-AGENTIC-SOC]`).** Preprint on multi-layer agentic AI orchestration for SOC alert synthesis and investigation. |
| `[7]` | R. Yang, J. Xu, Z. Liu, N. Fendley, Y. Hong, Z. Li, and Y. Cao, "SoK: When Safe Agents Fail Together: The Security of Multi Agent LLM Systems," arXiv:`2609.00595` (`https://arxiv.org/abs/2609.00595`), 2026. | **Verified (replaces `[TODO-REF-AGENTIC-SOC]`).** Systematization of trust-boundary and cascading failure risks in multi-agent systems. |

---

## 2. Verified Authoritative Technical Documentation (`[TODO-REF-TOOLS]`)

| Key | Organization & Document | Official URL | Cited Role |
| --- | --- | --- | --- |
| `[8]` | MITRE Corporation, "MITRE ATT&CK Knowledge Base" | `https://attack.mitre.org/` | Static category-based tactic/technique suggestion taxonomy (explicitly marked unconfirmed). |
| `[9]` | Open Information Security Foundation (OISF), "Suricata User Guide — EVE JSON Output" | `https://docs.suricata.io/` | Schema basis for offline Suricata EVE NDJSON ingestion and normalization. |
| `[10]` | Wazuh, Inc., "Wazuh Documentation — Wazuh Indexer" | `https://documentation.wazuh.com/` | Schema basis for Wazuh alert normalization and offline NDJSON/mocked Indexer ingestion. |
| `[11]` | LangChain, Inc., "LangGraph Documentation" | `https://langchain-ai.github.io/langgraph/` | Stateful directed-graph orchestration framework connecting the six SOC agents. |
