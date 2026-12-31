"""Automated tests for Equal-Scale (160k) Controlled XGBoost Experiment."""

from __future__ import annotations

import json
from pathlib import Path
import sys

BACKEND_DIR = Path(__file__).resolve().parents[2]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from research_experiments.exp_config import assert_production_model_intact  # noqa: E402
from research_experiments.xgb_equal_scale.run_equal_scale_experiment import (  # noqa: E402
    REPORT_PATH,
    RESULTS_PATH,
)


def test_equal_scale_experiment_outputs_and_constraints():
    sha = assert_production_model_intact()
    assert RESULTS_PATH.exists(), "Missing equal_scale_results.json"
    assert REPORT_PATH.exists(), "Missing EQUAL_SCALE_REPORT.md"

    data = json.loads(RESULTS_PATH.read_text(encoding="utf-8"))
    assert data["metadata"]["active_model_sha256"] == sha
    assert data["metadata"]["feature_count"] == 77
    assert data["metadata"]["class_count"] == 15
    assert data["metadata"]["production_model_modified"] is False

    audit = data["dataset_audit"]
    assert audit["zero_overlap_verified"] is True
    assert audit["split_sizes"]["train"] == 160_000
    assert audit["split_sizes"]["val"] == 20_000
    assert audit["split_sizes"]["stratified_test"] == 40_000

    names = {m["name"] for m in data["models"]}
    assert names == {"orig_d8", "reg_d5", "reg_d6", "reg_d5_weighted", "reg_d6_weighted"}

    for m in data["models"]:
        assert Path(m["model_path"]).exists()
        assert len(m["stratified_test_metrics"]["confusion_matrix"]) == 15
        assert len(m["chronological_test_metrics"]["confusion_matrix"]) == 15
        assert 0.0 <= m["monday_cross_day_benign_fpr"] <= 1.0

    assert data["best_model_name"] in names
