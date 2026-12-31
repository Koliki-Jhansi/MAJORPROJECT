"""Automated tests for Controlled XGBoost Overfitting-Reduction Experiment."""

from __future__ import annotations

import json
from pathlib import Path
import sys

BACKEND_DIR = Path(__file__).resolve().parents[2]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from research_experiments.exp_config import assert_production_model_intact  # noqa: E402
from research_experiments.xgb_overfitting_control.run_overfitting_control import (  # noqa: E402
    CANDIDATE_CONFIGS,
    REPORT_PATH,
    RESULTS_PATH,
)


def test_overfitting_control_results_and_constraints():
    sha = assert_production_model_intact()
    assert RESULTS_PATH.exists(), "Missing experiment_results.json"
    assert REPORT_PATH.exists(), "Missing OVERFITTING_CONTROL_REPORT.md"

    data = json.loads(RESULTS_PATH.read_text(encoding="utf-8"))
    assert data["metadata"]["active_model_sha256"] == sha
    assert data["metadata"]["feature_count"] == 77
    assert data["metadata"]["class_count"] == 15
    assert data["metadata"]["production_model_modified"] is False
    assert data["dataset_audit"]["zero_overlap_verified"] is True

    candidates = data["candidates"]
    assert len(candidates) == len(CANDIDATE_CONFIGS)

    # Verify all required hyperparameter values are covered
    assert {c["params"]["max_depth"] for c in candidates} == {4, 5, 6}
    assert {c["params"]["min_child_weight"] for c in candidates} == {3, 5}
    assert {c["params"]["subsample"] for c in candidates} == {0.8}
    assert {c["params"]["colsample_bytree"] for c in candidates} == {0.8}
    assert {c["params"]["reg_lambda"] for c in candidates} == {1, 3, 5}
    assert {c["params"]["reg_alpha"] for c in candidates} == {0.1, 0.5, 1.0}

    for c in candidates:
        assert Path(c["model_path"]).exists()
        assert 0.0 <= c["test_metrics"]["accuracy"] <= 1.0
        assert 0.0 <= c["test_metrics"]["macro_f1"] <= 1.0
        assert 0.0 <= c["monday_cross_day_benign_fpr"] <= 1.0
        assert c["best_iteration"] > 0

    assert data["best_candidate_name"] in {c["name"] for c in candidates}
