"""Automated tests for Independent Session-Grouped Robustness Evaluation."""

from __future__ import annotations

import json
from pathlib import Path
import sys

BACKEND_DIR = Path(__file__).resolve().parents[2]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from research_experiments.exp_config import assert_production_model_intact  # noqa: E402
from research_experiments.xgb_robustness.run_robustness_eval import (  # noqa: E402
    REPORT_PATH,
    RESULTS_PATH,
    WEIGHT_SWEEP,
)


def test_robustness_outputs_and_constraints():
    sha = assert_production_model_intact()
    assert RESULTS_PATH.exists(), "Missing robustness_results.json"
    assert REPORT_PATH.exists(), "Missing ROBUSTNESS_REPORT.md"

    data = json.loads(RESULTS_PATH.read_text(encoding="utf-8"))
    assert data["metadata"]["active_model_sha256"] == sha
    assert data["metadata"]["production_model_modified"] is False

    audit = data["session_grouped_audit"]
    assert audit["zero_group_overlap_verified"] is True
    assert audit["zero_hash_overlap_verified"] is True

    sweep = data["weight_sensitivity_sweep"]
    assert [m["weight"] for m in sweep] == list(WEIGHT_SWEEP)

    for m in [
        data["identical_test_comparison"]["active_model"],
        data["identical_test_comparison"]["reg_d6_weighted_from_equal_scale"],
        *sweep,
    ]:
        assert len(m["confusion_matrix"]) == 15
        cal = m["calibration"]
        assert cal["log_loss"] >= 0.0
        assert 0.0 <= cal["ece_10_bins"] <= 1.0
        assert 0.0 <= cal["high_conf_ge90_error_rate"] <= 1.0
