"""Unit tests for offline research experiment modules (no production side effects)."""

from pathlib import Path
import sys

import numpy as np

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from ml.predict import load_trained_bundle  # noqa: E402
from research_experiments.exp_config import (  # noqa: E402
    EXPECTED_ACTIVE_SHA256,
    assert_production_model_intact,
)
from research_experiments.phase1_augmentation import generate_smote_samples  # noqa: E402
from research_experiments.phase3_adversarial import (  # noqa: E402
    IMMUTABLE_OR_FLAG_FEATURES,
    perturb_validity_constrained,
)
from research_experiments.phase4_shap_explainability import spearman_rank_corr  # noqa: E402


def test_active_model_sha256_and_schema_intact():
    assert assert_production_model_intact() == EXPECTED_ACTIVE_SHA256
    bundle = load_trained_bundle()
    assert len(bundle["feature_columns"]) == 77
    assert len(bundle["label_encoder"].classes_) == 15


def test_smote_generates_finite_bounded_samples():
    rng = np.random.default_rng(42)
    X_cls = rng.normal(loc=1.0, scale=0.2, size=(12, 77)).astype(np.float32)
    synth, mean_dist = generate_smote_samples(X_cls, n_to_generate=20, seed=42)
    assert synth.shape == (20, 77)
    assert np.isfinite(synth).all()
    assert mean_dist >= 0.0


def test_adversarial_perturbation_respects_immutable_features_and_nonneg_bounds():
    bundle = load_trained_bundle()
    fcols = list(bundle["feature_columns"])
    scl = bundle["scaler"]
    X_raw = np.abs(np.ones((4, 77), dtype=np.float32))
    X_sc = scl.transform(X_raw).astype(np.float32)
    y = np.array([1, 2, 0, 1])
    ben_c = np.zeros(77, dtype=np.float32)
    atk_c = np.ones(77, dtype=np.float32)
    mutable_mask = np.array([c not in IMMUTABLE_OR_FLAG_FEATURES for c in fcols], dtype=np.float32)
    raw_mins = np.zeros(77, dtype=np.float32)

    X_pert_sc, l2 = perturb_validity_constrained(X_sc, y, ben_c, atk_c, mutable_mask, 0.2, scl, raw_mins)
    assert np.isfinite(X_pert_sc).all()
    assert l2 >= 0.0
    X_pert_raw = scl.inverse_transform(X_pert_sc)
    assert np.all(X_pert_raw >= -1e-4)
    for i, col in enumerate(fcols):
        if col in IMMUTABLE_OR_FLAG_FEATURES:
            np.testing.assert_allclose(X_pert_sc[:, i], X_sc[:, i], atol=1e-5)


def test_spearman_rank_corr_bounds():
    a = np.array([1.0, 2.0, 3.0, 4.0, 5.0])
    assert abs(spearman_rank_corr(a, a) - 1.0) < 1e-6
    assert abs(spearman_rank_corr(a, -a) + 1.0) < 1e-6
