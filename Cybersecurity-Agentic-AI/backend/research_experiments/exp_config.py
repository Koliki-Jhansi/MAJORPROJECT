"""Shared configuration and safety guards for offline research experiments."""

from __future__ import annotations

import hashlib
from pathlib import Path
import psutil

ROOT_DIR = Path(r"C:\Users\kolik\OneDrive\Documents\Major\Cybersecurity-Agentic-AI")
BACKEND_DIR = ROOT_DIR / "backend"
EXP_DIR = BACKEND_DIR / "research_experiments"
PLOTS_DIR = EXP_DIR / "plots"
ARTIFACTS_DIR = EXP_DIR / "artifacts"
RESULTS_DIR = EXP_DIR / "results"

for _d in (EXP_DIR, PLOTS_DIR, ARTIFACTS_DIR, RESULTS_DIR):
    _d.mkdir(parents=True, exist_ok=True)

ACTIVE_MODEL_PATH = BACKEND_DIR / "trained_models" / "active_model.joblib"
EXPECTED_ACTIVE_SHA256 = "80249007AD4D7AB6A78584CE3E5E615A7DA2DB9B39E761C3F7F7226779BAB8DE"
PREPARED_CSV = BACKEND_DIR / "dataset" / "prepared" / "cicids2017_prepared.csv"
RAW_CVE_DIR = BACKEND_DIR / "dataset" / "MachineLearningCVE"

RANDOM_SEEDS = [42, 101, 202, 303, 404]


def get_active_model_sha256() -> str:
    """Compute SHA-256 of the frozen production model without modifying it."""
    h = hashlib.sha256()
    with ACTIVE_MODEL_PATH.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest().upper()


def assert_production_model_intact() -> str:
    """Verify active_model.joblib has not been altered."""
    digest = get_active_model_sha256()
    if digest != EXPECTED_ACTIVE_SHA256:
        raise RuntimeError(f"active_model.joblib SHA-256 mismatch: {digest} != {EXPECTED_ACTIVE_SHA256}")
    return digest


def current_rss_mb() -> float:
    """Return current process RSS memory usage in MiB."""
    return round(psutil.Process().memory_info().rss / (1024 * 1024), 2)
