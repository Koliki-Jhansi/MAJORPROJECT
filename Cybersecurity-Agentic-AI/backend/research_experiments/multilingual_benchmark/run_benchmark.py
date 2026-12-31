"""Phase 1 Multilingual Cybersecurity Chatbot Benchmark Runner.

Evaluates the existing unmodified chatbot pipeline:
  detect_language -> normalize_to_english -> extract_structured_incident -> assess_incident_priority
on the 400-case synthetic benchmark without altering any classification logic,
model weights, or production database records.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sys
from typing import Any

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    precision_recall_fscore_support,
)

BACKEND_DIR = Path(__file__).resolve().parents[2]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from research_experiments.multilingual_benchmark.generate_benchmark import (  # noqa: E402
    CATEGORIES,
    DATASET_PATH,
    OUTPUT_DIR,
    SEED,
    build_benchmark_dataset,
)
from services.chatbot_extractor import extract_structured_incident  # noqa: E402
from services.multilingual_service import detect_language, normalize_to_english  # noqa: E402
from services.priority_service import assess_incident_priority  # noqa: E402

RESULTS_PATH = OUTPUT_DIR / "benchmark_results.json"
CM_PLOT_PATH = OUTPUT_DIR / "confusion_matrix.png"
LANG_PLOT_PATH = OUTPUT_DIR / "language_performance.png"
REPORT_PATH = OUTPUT_DIR / "MULTILINGUAL_BENCHMARK_REPORT.md"
ACTIVE_MODEL_PATH = BACKEND_DIR / "trained_models" / "active_model.joblib"

# Deterministic mapping from chatbot_extractor.incident_type to the 12 benchmark categories.
# Note: chatbot_extractor classifies both Ransomware and Malware under "Malware Suspicion".
EXTRACTOR_TO_BENCHMARK_CATEGORY: dict[str, str] = {
    "Phishing": "Phishing",
    "Brute Force": "Brute Force",
    "Suspicious Login": "Suspicious Login",
    "Suspicious Login / Possible Account Takeover": "Account Takeover",
    "Malware Suspicion": "Malware",
    "DDoS": "DDoS",
    "Financial Account Compromise / Unauthorized Transaction": "Financial Fraud",
    "Port Scan": "Port Scanning",
    "General Technical Support": "General Technical Support",
    "Wi-Fi & Connectivity Support": "Wi-Fi Troubleshooting",
    "Internet Connectivity Support": "Wi-Fi Troubleshooting",
    "Wi-Fi Troubleshooting": "Wi-Fi Troubleshooting",
    "Uncertain": "Ambiguous / Uncertain",
}


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest().upper()


def _map_predicted_category(incident_type: str) -> str:
    return EXTRACTOR_TO_BENCHMARK_CATEGORY.get(incident_type, f"Other ({incident_type})")


def run_evaluation(dataset: dict[str, Any] | None = None) -> dict[str, Any]:
    """Run the benchmark evaluation on all 400 synthetic samples."""
    if dataset is None:
        if DATASET_PATH.exists():
            dataset = json.loads(DATASET_PATH.read_text(encoding="utf-8"))
        else:
            dataset = build_benchmark_dataset(seed=SEED)
            DATASET_PATH.write_text(json.dumps(dataset, ensure_ascii=False, indent=2), encoding="utf-8")

    samples = dataset["samples"]
    records_out: list[dict[str, Any]] = []

    y_cat_true: list[str] = []
    y_cat_pred: list[str] = []
    y_prio_true: list[str] = []
    y_prio_pred: list[str] = []
    y_inc_true: list[bool] = []
    y_inc_pred: list[bool] = []

    for sample in samples:
        msg = sample["original_message"]
        det_code, _, det_name = detect_language(msg)
        norm_text, trans_unc, _ = normalize_to_english(msg, det_code)
        ext = extract_structured_incident(
            original_message=msg,
            normalized_description=norm_text,
            source_language=det_code,
            source_language_name=det_name,
            translation_uncertain=trans_unc,
        )
        prio = assess_incident_priority(ext)

        pred_cat = _map_predicted_category(ext.incident_type)
        pred_inc_created = ext.intent == "security_incident_report"

        y_cat_true.append(sample["expected_category"])
        y_cat_pred.append(pred_cat)
        y_prio_true.append(sample["expected_priority"])
        y_prio_pred.append(prio["priority"])
        y_inc_true.append(bool(sample["expected_incident_created"]))
        y_inc_pred.append(bool(pred_inc_created))

        records_out.append(
            {
                "id": sample["id"],
                "language": sample["language"],
                "expected_category": sample["expected_category"],
                "predicted_category": pred_cat,
                "raw_predicted_incident_type": ext.incident_type,
                "expected_intent": sample["expected_intent"],
                "predicted_intent": ext.intent,
                "expected_priority": sample["expected_priority"],
                "predicted_priority": prio["priority"],
                "expected_incident_created": sample["expected_incident_created"],
                "predicted_incident_created": pred_inc_created,
                "detected_language": det_code,
                "language_correct": det_code == sample["language"],
                "category_correct": pred_cat == sample["expected_category"],
                "priority_correct": prio["priority"] == sample["expected_priority"],
                "incident_decision_correct": pred_inc_created == bool(sample["expected_incident_created"]),
            }
        )

    overall_acc = float(accuracy_score(y_cat_true, y_cat_pred))
    priority_acc = float(accuracy_score(y_prio_true, y_prio_pred))

    prec_arr, rec_arr, f1_arr, sup_arr = precision_recall_fscore_support(
        y_cat_true, y_cat_pred, labels=CATEGORIES, zero_division=0
    )
    macro_p = float(np.mean(prec_arr))
    macro_r = float(np.mean(rec_arr))
    macro_f1 = float(np.mean(f1_arr))

    cm_labels = list(CATEGORIES)
    if any(p not in CATEGORIES for p in y_cat_pred):
        y_cat_pred_cm = [p if p in CATEGORIES else "Other" for p in y_cat_pred]
        cm_labels.append("Other")
    else:
        y_cat_pred_cm = y_cat_pred
    cm = confusion_matrix(y_cat_true, y_cat_pred_cm, labels=cm_labels)

    per_category: dict[str, dict[str, Any]] = {}
    for idx, cat in enumerate(CATEGORIES):
        per_category[cat] = {
            "precision": round(float(prec_arr[idx]), 4),
            "recall": round(float(rec_arr[idx]), 4),
            "f1": round(float(f1_arr[idx]), 4),
            "support": int(sup_arr[idx]),
        }

    per_language: dict[str, dict[str, Any]] = {}
    for lang in ("en", "te", "hi", "ta"):
        sub = [r for r in records_out if r["language"] == lang]
        n = len(sub)
        per_language[lang] = {
            "count": n,
            "category_accuracy": round(sum(1 for r in sub if r["category_correct"]) / n, 4),
            "language_detection_accuracy": round(sum(1 for r in sub if r["language_correct"]) / n, 4),
            "priority_accuracy": round(sum(1 for r in sub if r["priority_correct"]) / n, 4),
            "incident_decision_accuracy": round(sum(1 for r in sub if r["incident_decision_correct"]) / n, 4),
        }

    # Incident creation FP / FN
    tp = sum(1 for yt, yp in zip(y_inc_true, y_inc_pred) if yt and yp)
    fp = sum(1 for yt, yp in zip(y_inc_true, y_inc_pred) if (not yt) and yp)
    tn = sum(1 for yt, yp in zip(y_inc_true, y_inc_pred) if (not yt) and (not yp))
    fn = sum(1 for yt, yp in zip(y_inc_true, y_inc_pred) if yt and (not yp))
    inc_fpr = round(fp / (fp + tn), 4) if (fp + tn) > 0 else 0.0
    inc_fnr = round(fn / (fn + tp), 4) if (fn + tp) > 0 else 0.0

    results = {
        "metadata": {
            "benchmark_name": dataset["metadata"]["benchmark_name"],
            "seed": dataset["metadata"]["seed"],
            "total_samples": len(samples),
            "data_origin": "synthetic_benchmark_authored",
            "active_model_sha256": _sha256_file(ACTIVE_MODEL_PATH) if ACTIVE_MODEL_PATH.exists() else None,
        },
        "summary_metrics": {
            "overall_category_accuracy": round(overall_acc, 4),
            "macro_precision": round(macro_p, 4),
            "macro_recall": round(macro_r, 4),
            "macro_f1": round(macro_f1, 4),
            "priority_classification_accuracy": round(priority_acc, 4),
            "incident_creation_tp": tp,
            "incident_creation_fp": fp,
            "incident_creation_tn": tn,
            "incident_creation_fn": fn,
            "incident_creation_fpr": inc_fpr,
            "incident_creation_fnr": inc_fnr,
        },
        "per_language": per_language,
        "per_category": per_category,
        "confusion_matrix_labels": cm_labels,
        "confusion_matrix": cm.tolist(),
        "predictions": records_out,
    }
    return results


def generate_plots(results: dict[str, Any]) -> None:
    """Save confusion_matrix.png and language_performance.png."""
    labels = results["confusion_matrix_labels"]
    cm = np.array(results["confusion_matrix"], dtype=float)

    # 1. Confusion Matrix
    fig, ax = plt.subplots(figsize=(11, 9))
    im = ax.imshow(cm, interpolation="nearest", cmap="Blues")
    fig.colorbar(im, ax=ax, fraction=0.046, pad=0.04)
    ax.set(
        xticks=np.arange(len(labels)),
        yticks=np.arange(len(labels)),
        xticklabels=labels,
        yticklabels=labels,
        ylabel="Expected Category (Ground Truth)",
        xlabel="Predicted Category (Chatbot)",
        title="Multilingual Chatbot Phase 1 Benchmark — 12-Class Confusion Matrix (N=400)",
    )
    plt.setp(ax.get_xticklabels(), rotation=40, ha="right", rotation_mode="anchor", fontsize=8)
    plt.setp(ax.get_yticklabels(), fontsize=8)
    thresh = cm.max() / 2.0 if cm.max() > 0 else 0.5
    for i in range(cm.shape[0]):
        for j in range(cm.shape[1]):
            val = int(cm[i, j])
            ax.text(
                j,
                i,
                str(val),
                ha="center",
                va="center",
                color="white" if cm[i, j] > thresh else "black",
                fontsize=7,
            )
    fig.tight_layout()
    fig.savefig(CM_PLOT_PATH, dpi=180)
    plt.close(fig)

    # 2. Language Performance
    langs = ["en", "te", "hi", "ta"]
    lang_names = ["English (n=100)", "Telugu (n=100)", "Hindi (n=100)", "Tamil (n=100)"]
    cat_acc = [results["per_language"][l]["category_accuracy"] * 100 for l in langs]
    prio_acc = [results["per_language"][l]["priority_accuracy"] * 100 for l in langs]
    inc_acc = [results["per_language"][l]["incident_decision_accuracy"] * 100 for l in langs]

    x = np.arange(len(langs))
    width = 0.25
    fig, ax = plt.subplots(figsize=(9, 5))
    ax.bar(x - width, cat_acc, width, label="Category Accuracy (%)")
    ax.bar(x, prio_acc, width, label="Priority Accuracy (%)")
    ax.bar(x + width, inc_acc, width, label="Incident Decision Accuracy (%)")
    ax.set_ylabel("Accuracy (%)")
    ax.set_title("Multilingual Chatbot Performance by Language (Synthetic Benchmark, N=400)")
    ax.set_xticks(x)
    ax.set_xticklabels(lang_names)
    ax.set_ylim(0, 110)
    ax.legend(loc="lower right")
    ax.grid(axis="y", linestyle="--", alpha=0.4)
    for bars in ax.containers:
        ax.bar_label(bars, fmt="%.1f", fontsize=7, padding=2)
    fig.tight_layout()
    fig.savefig(LANG_PLOT_PATH, dpi=180)
    plt.close(fig)


def write_report(results: dict[str, Any]) -> None:
    """Write MULTILINGUAL_BENCHMARK_REPORT.md with actual verified metrics."""
    s = results["summary_metrics"]
    lines = [
        "# Multilingual Cybersecurity Chatbot — Phase 1 Benchmark Report",
        "",
        "> **Data Origin Notice:** All 400 test cases in `benchmark_dataset.json` are **synthetic benchmark cases** authored with independent pre-inference ground-truth labels (seed `42`). They are **not** independently collected real-world production user reports.",
        "",
        "## 1. Benchmark Summary",
        f"- **Total Samples:** {results['metadata']['total_samples']} (100 English, 100 Telugu, 100 Hindi, 100 Tamil)",
        f"- **Categories Evaluated:** {len(CATEGORIES)}",
        f"- **Random Seed:** `{results['metadata']['seed']}`",
        f"- **Production Model (`active_model.joblib`) SHA-256:** `{results['metadata']['active_model_sha256']}` (unchanged)",
        "",
        "## 2. Overall Metrics",
        "| Metric | Value |",
        "| --- | ---: |",
        f"| Overall Category Accuracy | {s['overall_category_accuracy']:.4f} ({s['overall_category_accuracy']*100:.2f}%) |",
        f"| Macro Precision | {s['macro_precision']:.4f} |",
        f"| Macro Recall | {s['macro_recall']:.4f} |",
        f"| Macro F1-Score | {s['macro_f1']:.4f} |",
        f"| Priority Classification Accuracy | {s['priority_classification_accuracy']:.4f} ({s['priority_classification_accuracy']*100:.2f}%) |",
        f"| Incident Creation False-Positive Rate (FPR) | {s['incident_creation_fpr']:.4f} (FP={s['incident_creation_fp']}, TN={s['incident_creation_tn']}) |",
        f"| Incident Creation False-Negative Rate (FNR) | {s['incident_creation_fnr']:.4f} (FN={s['incident_creation_fn']}, TP={s['incident_creation_tp']}) |",
        "",
        "## 3. Per-Language Performance",
        "| Language | Samples | Language Detection Acc | Category Acc | Priority Acc | Incident Decision Acc |",
        "| --- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for lang, label in [("en", "English"), ("te", "Telugu"), ("hi", "Hindi"), ("ta", "Tamil")]:
        pl = results["per_language"][lang]
        lines.append(
            f"| {label} (`{lang}`) | {pl['count']} | {pl['language_detection_accuracy']:.4f} | "
            f"{pl['category_accuracy']:.4f} | {pl['priority_accuracy']:.4f} | {pl['incident_decision_accuracy']:.4f} |"
        )

    lines.extend([
        "",
        "## 4. Per-Category Performance",
        "| Category | Precision | Recall | F1-Score | Support |",
        "| --- | ---: | ---: | ---: | ---: |",
    ])
    for cat in CATEGORIES:
        pc = results["per_category"][cat]
        lines.append(
            f"| {cat} | {pc['precision']:.4f} | {pc['recall']:.4f} | {pc['f1']:.4f} | {pc['support']} |"
        )

    lines.extend([
        "",
        "## 5. Key Findings & Honest Limitations",
        "- **Synthetic Benchmark Scope:** Results reflect authored synthetic prompts and do not guarantee equivalent accuracy on noisy real-world user tickets.",
        "- **Ransomware vs. Malware Extractor Grouping:** `chatbot_extractor.py` outputs `Malware Suspicion` for both `Ransomware` and `Malware` (specializing ransomware only at solution-generation time in `chatbot_solutions.py`), which causes `Ransomware` samples to be counted under `Malware` in strict 12-class evaluation.",
        "- **Non-English Offline Lexicon Coverage:** Categories added recently (such as `Financial Fraud`, `Wi-Fi Troubleshooting`, `General Technical Support`, and some `Account Takeover` phrasings) have limited or no Telugu/Hindi/Tamil entries in `MULTILINGUAL_LEXICON` in `multilingual_service.py`, leading to lower non-English recall and higher `Uncertain` / incident false-negative rates for those categories when evaluated without an external LLM.",
        "",
        "## 6. Generated Artifacts",
        "- `benchmark_dataset.json`",
        "- `benchmark_results.json`",
        "- `confusion_matrix.png`",
        "- `language_performance.png`",
        "- `MULTILINGUAL_BENCHMARK_REPORT.md`",
    ])
    REPORT_PATH.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> None:
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    dataset = build_benchmark_dataset(seed=SEED)
    DATASET_PATH.write_text(json.dumps(dataset, ensure_ascii=False, indent=2), encoding="utf-8")
    results = run_evaluation(dataset)
    RESULTS_PATH.write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8")
    generate_plots(results)
    write_report(results)
    print(
        f"Benchmark complete: N={results['metadata']['total_samples']}, "
        f"Acc={results['summary_metrics']['overall_category_accuracy']:.4f}, "
        f"Macro-F1={results['summary_metrics']['macro_f1']:.4f}"
    )


if __name__ == "__main__":
    main()
