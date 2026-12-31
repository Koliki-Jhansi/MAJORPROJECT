# Multilingual Priority-Aware Cybersecurity Assistant — Validation Study

**Dataset:** `chatbot_benchmark_48.json` (**48 synthetic curated cases**, 12 per language across `en`, `te`, `hi`, `ta`; **not** real-world production user logs).  
**Results JSON:** `chatbot_study_results.json`  
**Script:** `run_chatbot_study.py`  
**Production Model (`active_model.joblib`) SHA-256:** `80249007AD4D7AB6A78584CE3E5E615A7DA2DB9B39E761C3F7F7226779BAB8DE` (unchanged)

---

## 1. Per-Language Breakdown (`48` Synthetic Curated Cases)

| Language (`code`) | Cases | Language Detection | Incident Extraction | Priority Match | Triage State Match |
| --- | ---: | ---: | ---: | ---: | ---: |
| **English (`en`)** | 12 | `12/12` (`100.0%`) | `12/12` (`100.0%`) | `9/12` (`75.0%`) | `12/12` (`100.0%`) |
| **Telugu (`te`)** | 12 | `12/12` (`100.0%`) | `10/12` (`83.3%`) | `8/12` (`66.7%`) | `10/12` (`83.3%`) |
| **Hindi (`hi`)** | 12 | `12/12` (`100.0%`) | `10/12` (`83.3%`) | `8/12` (`66.7%`) | `9/12` (`75.0%`) |
| **Tamil (`ta`)** | 12 | `12/12` (`100.0%`) | `10/12` (`83.3%`) | `8/12` (`66.7%`) | `10/12` (`83.3%`) |
| **Total** | **48** | **`48/48` (`100.0%`)** | **`42/48` (`87.5%`)** | **`33/48` (`68.8%`)** | **`41/48` (`85.4%`)** |

---

## 2. Component-Level Evaluation

### A. Language Detection
- **Accuracy:** `1.0000` (`48/48`), **Macro F1:** `1.0000`.
- **4×4 Confusion Matrix (`[en, te, hi, ta]`):** `[[12,0,0,0], [0,12,0,0], [0,0,12,0], [0,0,0,12]]`.

### B. Incident Extraction & Non-Fabrication
- **Overall Accuracy:** `0.8750` (`42/48`), **Macro F1:** `0.9065`.
- **Attack Categories (`9` categories × `4` cases = `36` cases):** `1.0000` Precision, Recall, and F1 on `Brute Force`, `DDoS`, `Infiltration`, `Malware Suspicion`, `Phishing`, `Port Scan`, `SQL Injection`, `Suspicious Login`, and `XSS`.
- **Normal vs. Uncertain:** `Normal / Non-Threat` (`support=8`): P=`1.0000`, R=`0.2500`, F1=`0.4000`; `Uncertain` (`support=4`): P=`0.4000`, R=`1.0000`, F1=`0.5714`. All `6` extraction misses were non-English `Normal / Non-Threat` descriptions safely defaulting to `Uncertain` (`Unknown / Needs Triage`) rather than fabricating a `Normal` or `Critical` label.
- **Non-Fabrication:** `43/43` (`100%`) no-IP inputs preserved `source_ip=None`; `19/19` (`100%`) no-asset inputs preserved `affected_asset=None`.

### C. Priority Classification (`4` Classes + `Unknown / Needs Triage`)
- **Accuracy:** `0.6875`, **Macro Precision:** `0.6698`, **Macro Recall:** `0.6503`, **Macro F1:** `0.6474`, **Triage State Accuracy:** `0.8542` (`41/48`).
- **4×4 Confusion Matrix (`[Critical, High, Medium, Low]`):** `[[9,4,0,0], [0,10,1,0], [0,0,12,4], [0,0,6,2]]`.

| Priority Class | Precision | Recall | F1 | Support |
| --- | ---: | ---: | ---: | ---: |
| `Critical` | `1.0000` | `0.6923` | `0.8182` | 13 |
| `High` | `0.7143` | `0.9091` | `0.8000` | 11 |
| `Medium` | `0.6316` | `0.7500` | `0.6857` | 16 |
| `Low` | `0.3333` | `0.2500` | `0.2857` | 8 |

### D. Recommendation Quality & Safety
- **5-Part Completeness:** `1.0000` (`48/48`).
- **Simulation-Only / Non-Destructive Safety:** `1.0000` (`48/48`, `RESPONSE_SIMULATION_MODE=True`).
- **Escalation Appropriateness:** `0.8750` (`42/48`; the `6` conservative escalations correspond to the `6` non-English `Normal` inputs that defaulted to `Uncertain`).

---

## 3. Baselines, Ablations & Latency

| Experiment / Component | Result |
| --- | ---: |
| **Ablation (`-Multilingual Normalization`)** | Extraction Accuracy drops `0.8750` $\rightarrow$ `0.6458` (`-22.92%`) |
| **Baseline (`Naive Confidence-Only Priority`)** | Priority Acc `0.3125` / Macro F1 `0.2821` vs. Full `0.6875` / `0.6474` |
| **Latency: Language Detection (mean)** | `0.342 ms` |
| **Latency: Normalization (mean, offline lexicon)** | `0.120 ms` |
| **Latency: Extraction (mean, incl. TF-IDF+LR)** | `11.404 ms` |
| **Latency: Priority + Solution (mean)** | `0.031 ms` + `0.013 ms` |
| **End-to-End Offline Pipeline (mean / p95)** | **`11.917 ms` / `17.994 ms`** (excludes LLM HTTP & DB commit) |

---

## 4. Publication-Readiness & Recommended IEEE Paper Updates
- **Publication Readiness:** Suitable as an **engineering & governance contribution** demonstrating multilingual triage, non-fabrication, `Unknown / Needs Triage` safety, and six-agent HITL escalation. Must be framed honestly as evaluated on a **48-case synthetic curated benchmark** in offline deterministic mode, not real-world multilingual SOC user logs.
- **Recommended IEEE Paper Sections to Update:**
  - **Section III (`System Design and Methodology`):** Add a concise subsection describing the Multilingual Priority-Aware Cybersecurity Assistant (`multilingual_service`, `chatbot_extractor`, `priority_service` with `Unknown / Needs Triage`, and six-agent LangGraph integration).
  - **Section V (`Results and Discussion`):** Add a compact table summarizing the 48-case multilingual evaluation (`100%` script detection, `87.5%` extraction vs. `64.58%` no-translation ablation, `0.6474` priority Macro F1 vs. `0.2821` naive confidence baseline, `100%` non-fabrication, `11.92 ms` offline mean latency).
  - **Section VI (`Limitations`):** State that offline evaluation relies on a 48-case synthetic benchmark and deterministic lexicon normalization when `LLM_PROVIDER=none`.
