"""Automated unit tests for corrected Phase 3 metric calculations and constraints."""

from pathlib import Path
import sys

import numpy as np
import pandas as pd

BACKEND_DIR = Path(__file__).resolve().parent.parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from ml.predict import load_trained_bundle  # noqa: E402
from research_experiments.exp_config import EXPECTED_ACTIVE_SHA256, assert_production_model_intact  # noqa: E402
from research_experiments.phase3_corrected.run_corrected_phase3 import (  # noqa: E402
    IMMUTABLE_OR_FLAG_FEATURES,
    compute_fixed15_metrics,
    perturb_proportional_median_pull_raw,
)


def test_fixed15_macro_f1_keeps_15_class_denominator():
    class_names = [f"C{i}" for i in range(15)]
    y_true = np.array([0, 0, 1, 2])
    y_pred = np.array([0, 0, 1, 2])
    m = compute_fixed15_metrics(y_true, y_pred, class_names, benign_idx=0)
    # Only 3 of 15 classes present -> fixed 15-class macro F1 must be 3/15 = 0.2
    assert abs(m["macro_f1_15class"] - 0.2) < 1e-6
    assert m["accuracy"] == 1.0
    assert m["benign_fpr"] == 0.0


def test_unseen_perturbation_preserves_immutable_and_nonneg():
    bundle = load_trained_bundle()
    fcols = list(bundle["feature_columns"])
    imp = bundle["imputer"]
    scl = bundle["scaler"]
    X_df = pd.DataFrame(np.ones((5, 77), dtype=np.float32) * 10.0, columns=fcols)
    y = np.array([1, 2, 0, 1, 3])
    ben_med = np.ones(77, dtype=np.float32) * 2.0
    atk_med = np.ones(77, dtype=np.float32) * 20.0
    mutable_mask = np.array([c not in IMMUTABLE_OR_FLAG_FEATURES for c in fcols], dtype=np.float32)
    raw_mins = np.zeros(77, dtype=np.float32)

    Xp_df, l2 = perturb_proportional_median_pull_raw(
        X_df, y, imp, scl, ben_med, atk_med, mutable_mask, delta=0.3, raw_mins=raw_mins, benign_idx=0, seed=42
    )
    assert l2 >= 0.0
    assert np.isfinite(Xp_df.to_numpy()).all()
    assert (Xp_df.to_numpy() >= 0.0).all()
    for col in IMMUTABLE_OR_FLAG_FEATURES:
        if col in fcols:
            np.testing.assert_allclose(Xp_df[col].to_numpy(), X_df[col].to_numpy(), atol=1e-5)


def test_production_model_sha256_intact():
    assert assert_production_model_intact() == EXPECTED_ACTIVE_SHA256
