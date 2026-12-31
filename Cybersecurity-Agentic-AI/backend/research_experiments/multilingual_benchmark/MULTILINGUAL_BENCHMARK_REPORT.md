# Multilingual Cybersecurity Chatbot — Phase 1 Benchmark Report

> **Data Origin Notice:** All 400 test cases in `benchmark_dataset.json` are **synthetic benchmark cases** authored with independent pre-inference ground-truth labels (seed `42`). They are **not** independently collected real-world production user reports.

## 1. Benchmark Summary
- **Total Samples:** 400 (100 English, 100 Telugu, 100 Hindi, 100 Tamil)
- **Categories Evaluated:** 12
- **Random Seed:** `42`
- **Production Model (`active_model.joblib`) SHA-256:** `80249007AD4D7AB6A78584CE3E5E615A7DA2DB9B39E761C3F7F7226779BAB8DE` (unchanged)

## 2. Overall Metrics
| Metric | Value |
| --- | ---: |
| Overall Category Accuracy | 0.6175 (61.75%) |
| Macro Precision | 0.7272 |
| Macro Recall | 0.6123 |
| Macro F1-Score | 0.5847 |
| Priority Classification Accuracy | 0.5250 (52.50%) |
| Incident Creation False-Positive Rate (FPR) | 0.0000 (FP=0, TN=96) |
| Incident Creation False-Negative Rate (FNR) | 0.2105 (FN=64, TP=240) |

## 3. Per-Language Performance
| Language | Samples | Language Detection Acc | Category Acc | Priority Acc | Incident Decision Acc |
| --- | ---: | ---: | ---: | ---: | ---: |
| English (`en`) | 100 | 1.0000 | 0.8300 | 0.7600 | 0.9700 |
| Telugu (`te`) | 100 | 1.0000 | 0.5500 | 0.4600 | 0.8000 |
| Hindi (`hi`) | 100 | 1.0000 | 0.5500 | 0.4300 | 0.8000 |
| Tamil (`ta`) | 100 | 1.0000 | 0.5400 | 0.4500 | 0.7900 |

## 4. Per-Category Performance
| Category | Precision | Recall | F1-Score | Support |
| --- | ---: | ---: | ---: | ---: |
| Phishing | 1.0000 | 0.9167 | 0.9565 | 36 |
| Brute Force | 1.0000 | 0.9444 | 0.9714 | 36 |
| Suspicious Login | 1.0000 | 0.8611 | 0.9254 | 36 |
| Account Takeover | 1.0000 | 0.2500 | 0.4000 | 36 |
| Ransomware | 0.0000 | 0.0000 | 0.0000 | 32 |
| Malware | 0.5161 | 1.0000 | 0.6809 | 32 |
| DDoS | 1.0000 | 0.9688 | 0.9841 | 32 |
| Financial Fraud | 1.0000 | 0.2500 | 0.4000 | 32 |
| Port Scanning | 1.0000 | 0.9062 | 0.9508 | 32 |
| General Technical Support | 0.0000 | 0.0000 | 0.0000 | 32 |
| Wi-Fi Troubleshooting | 1.0000 | 0.2500 | 0.4000 | 32 |
| Ambiguous / Uncertain | 0.2105 | 1.0000 | 0.3478 | 32 |

## 5. Key Findings & Honest Limitations
- **Synthetic Benchmark Scope:** Results reflect authored synthetic prompts and do not guarantee equivalent accuracy on noisy real-world user tickets.
- **Ransomware vs. Malware Extractor Grouping:** `chatbot_extractor.py` outputs `Malware Suspicion` for both `Ransomware` and `Malware` (specializing ransomware only at solution-generation time in `chatbot_solutions.py`), which causes `Ransomware` samples to be counted under `Malware` in strict 12-class evaluation.
- **Non-English Offline Lexicon Coverage:** Categories added recently (such as `Financial Fraud`, `Wi-Fi Troubleshooting`, `General Technical Support`, and some `Account Takeover` phrasings) have limited or no Telugu/Hindi/Tamil entries in `MULTILINGUAL_LEXICON` in `multilingual_service.py`, leading to lower non-English recall and higher `Uncertain` / incident false-negative rates for those categories when evaluated without an external LLM.

## 6. Generated Artifacts
- `benchmark_dataset.json`
- `benchmark_results.json`
- `confusion_matrix.png`
- `language_performance.png`
- `MULTILINGUAL_BENCHMARK_REPORT.md`
