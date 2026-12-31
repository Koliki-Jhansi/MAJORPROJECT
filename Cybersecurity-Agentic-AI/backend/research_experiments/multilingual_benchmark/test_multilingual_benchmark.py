"""Automated tests for Phase 1 Multilingual Cybersecurity Chatbot Research Benchmark."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sys

BACKEND_DIR = Path(__file__).resolve().parents[2]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from research_experiments.multilingual_benchmark.generate_benchmark import (  # noqa: E402
    CATEGORIES,
    DATASET_PATH,
    SEED,
    build_benchmark_dataset,
)
from research_experiments.multilingual_benchmark.run_benchmark import (  # noqa: E402
    ACTIVE_MODEL_PATH,
    CM_PLOT_PATH,
    LANG_PLOT_PATH,
    REPORT_PATH,
    RESULTS_PATH,
    run_evaluation,
)

EXPECTED_ACTIVE_SHA256 = "80249007AD4D7AB6A78584CE3E5E615A7DA2DB9B39E761C3F7F7226779BAB8DE"


def test_benchmark_dataset_schema_and_reproducibility():
    d1 = build_benchmark_dataset(seed=SEED)
    d2 = build_benchmark_dataset(seed=SEED)
    assert d1 == d2
    assert d1["metadata"]["total_samples"] == 400
    assert d1["metadata"]["language_counts"] == {"en": 100, "te": 100, "hi": 100, "ta": 100}
    assert set(d1["metadata"]["category_counts"].keys()) == set(CATEGORIES)

    for sample in d1["samples"]:
        assert sample["original_message"].strip()
        assert sample["language"] in {"en", "te", "hi", "ta"}
        assert sample["expected_intent"]
        assert sample["expected_category"] in CATEGORIES
        assert sample["expected_priority"] in {"Critical", "High", "Medium", "Low", "Not Applicable"}
        assert "expected_affected_asset" in sample
        assert isinstance(sample["expected_incident_created"], bool)
        assert sample["data_origin"] == "synthetic_benchmark_authored"


def test_benchmark_artifacts_and_metrics_exist_and_are_consistent():
    for path in (DATASET_PATH, RESULTS_PATH, CM_PLOT_PATH, LANG_PLOT_PATH, REPORT_PATH):
        assert path.exists(), f"Missing benchmark artifact: {path}"
        assert path.stat().st_size > 0, f"Empty benchmark artifact: {path}"

    results = json.loads(RESULTS_PATH.read_text(encoding="utf-8"))
    assert results["metadata"]["total_samples"] == 400
    assert len(results["predictions"]) == 400
    n_cm = len(results["confusion_matrix_labels"])
    assert n_cm >= 12
    assert len(results["confusion_matrix"]) == n_cm
    assert all(len(row) == n_cm for row in results["confusion_matrix"])
    assert sum(sum(row) for row in results["confusion_matrix"]) == 400

    for lang in ("en", "te", "hi", "ta"):
        assert results["per_language"][lang]["count"] == 100

    s = results["summary_metrics"]
    assert 0.0 <= s["overall_category_accuracy"] <= 1.0
    assert 0.0 <= s["macro_precision"] <= 1.0
    assert 0.0 <= s["macro_recall"] <= 1.0
    assert 0.0 <= s["macro_f1"] <= 1.0
    assert 0.0 <= s["priority_classification_accuracy"] <= 1.0
    assert 0.0 <= s["incident_creation_fpr"] <= 1.0
    assert 0.0 <= s["incident_creation_fnr"] <= 1.0

    # Verify live re-evaluation matches saved summary metrics deterministically
    live = run_evaluation(json.loads(DATASET_PATH.read_text(encoding="utf-8")))
    assert live["summary_metrics"] == s


def test_active_model_sha256_unchanged():
    h = hashlib.sha256()
    with ACTIVE_MODEL_PATH.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    assert h.hexdigest().upper() == EXPECTED_ACTIVE_SHA256
