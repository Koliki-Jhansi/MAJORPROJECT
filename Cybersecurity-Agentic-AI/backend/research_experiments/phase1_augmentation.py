"""Phase 1: Generative Data Augmentation Experiment (Baseline vs SMOTE vs CTGAN).

- Uses identical duplicate-aware train/val/test splits across 5 random seeds.
- Fits SimpleImputer & StandardScaler strictly on training data.
- Applies SMOTE strictly to training data for selected minority classes.
- Verifies generated synthetic records are finite, valid, and checks nearest-neighbor similarity.
- Documents CTGAN as skipped due to missing ctgan/sdv/torch dependencies on 8 GB RAM host.
"""

from __future__ import annotations

import gc
import json
from pathlib import Path
import sys
import time
from typing import Any

import numpy as np
from sklearn.impute import SimpleImputer
from sklearn.metrics import accuracy_score, classification_report, precision_recall_fscore_support
from sklearn.model_selection import train_test_split
from sklearn.neighbors import NearestNeighbors
from sklearn.preprocessing import LabelEncoder, StandardScaler
from xgboost import XGBClassifier

EXP_DIR = Path(__file__).resolve().parent
BACKEND_DIR = EXP_DIR.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from ml.predict import load_trained_bundle
from ml.preprocessing import load_csv_datasets_stratified
from research_experiments.exp_config import (
    PREPARED_CSV,
    RANDOM_SEEDS,
    RESULTS_DIR,
    assert_production_model_intact,
    current_rss_mb,
)

MINORITY_TARGETS = [
    "Web Attack - Brute Force",
    "Web Attack - XSS",
    "Web Attack - Sql Injection",
    "Infiltration",
    "Bot",
    "Heartbleed",
]
TARGET_MIN_SAMPLES = 250


def generate_smote_samples(
    X_cls: np.ndarray,
    n_to_generate: int,
    seed: int,
    k_neighbors: int = 5,
) -> tuple[np.ndarray, float]:
    """Generate synthetic minority samples via SMOTE and measure mean nearest-neighbor distance."""
    if n_to_generate <= 0 or len(X_cls) < 2:
        return np.empty((0, X_cls.shape[1]), dtype=np.float32), 0.0

    rng = np.random.default_rng(seed)
    k = min(k_neighbors, len(X_cls) - 1)
    nn = NearestNeighbors(n_neighbors=k + 1).fit(X_cls)
    _, indices = nn.kneighbors(X_cls)

    base_idx = rng.integers(0, len(X_cls), size=n_to_generate)
    nbr_choice = rng.integers(1, k + 1, size=n_to_generate)
    alpha = rng.uniform(0.0, 1.0, size=(n_to_generate, 1)).astype(np.float32)

    X_base = X_cls[base_idx]
    X_nbr = X_cls[indices[base_idx, nbr_choice]]
    synth = (X_base + alpha * (X_nbr - X_base)).astype(np.float32)

    dists, _ = nn.kneighbors(synth, n_neighbors=1)
    mean_nn_dist = float(np.mean(dists))
    return synth, round(mean_nn_dist, 6)


def eval_split(yt: np.ndarray, yp: np.ndarray, class_names: list[str], benign_idx: int) -> dict[str, Any]:
    acc = float(accuracy_score(yt, yp))
    mp, mr, mf1, _ = precision_recall_fscore_support(yt, yp, average="macro", zero_division=0)
    _, _, wf1, _ = precision_recall_fscore_support(yt, yp, average="weighted", zero_division=0)
    b_mask = yt == benign_idx
    b_fpr = float(np.sum((yp != benign_idx) & b_mask) / max(1, np.sum(b_mask)))

    rep = classification_report(
        yt, yp, labels=list(range(len(class_names))), target_names=class_names, output_dict=True, zero_division=0
    )
    minority = {
        c: {
            "precision": round(float(rep[c]["precision"]), 4),
            "recall": round(float(rep[c]["recall"]), 4),
            "f1": round(float(rep[c]["f1-score"]), 4),
            "support": int(rep[c]["support"]),
        }
        for c in MINORITY_TARGETS
    }
    return {
        "accuracy": round(acc, 6),
        "macro_precision": round(float(mp), 6),
        "macro_recall": round(float(mr), 6),
        "macro_f1": round(float(mf1), 6),
        "weighted_f1": round(float(wf1), 6),
        "benign_fpr": round(b_fpr, 6),
        "minority_classes": minority,
    }


def aggregate_seeds(runs: list[dict[str, Any]]) -> dict[str, Any]:
    keys = ["accuracy", "macro_precision", "macro_recall", "macro_f1", "weighted_f1", "benign_fpr"]
    summary = {}
    for k in keys:
        vals = [r[k] for r in runs]
        summary[k] = {"mean": round(float(np.mean(vals)), 6), "std": round(float(np.std(vals)), 6)}
    min_summary = {}
    for c in MINORITY_TARGETS:
        f1s = [r["minority_classes"][c]["f1"] for r in runs]
        recs = [r["minority_classes"][c]["recall"] for r in runs]
        min_summary[c] = {
            "f1_mean": round(float(np.mean(f1s)), 4),
            "f1_std": round(float(np.std(f1s)), 4),
            "recall_mean": round(float(np.mean(recs)), 4),
            "recall_std": round(float(np.std(recs)), 4),
            "support": runs[0]["minority_classes"][c]["support"],
        }
    summary["minority_classes"] = min_summary
    return summary


def main() -> None:
    sha_before = assert_production_model_intact()
    t0 = time.perf_counter()

    bundle = load_trained_bundle()
    feature_cols: list[str] = list(bundle["feature_columns"])
    le: LabelEncoder = bundle["label_encoder"]
    class_names = [str(c) for c in le.classes_]
    benign_idx = class_names.index("BENIGN")

    print("Phase 1: Loading 100k stratified sample & deduplicating on 77 features...", flush=True)
    df, _ = load_csv_datasets_stratified(PREPARED_CSV, target_column="Label", max_rows=100000)
    X_raw = df[feature_cols].replace([np.inf, -np.inf], np.nan).astype(np.float32)
    y_raw = le.transform(df["Label"].astype(str).str.strip())
    keep = ~X_raw.duplicated(keep="first").to_numpy()
    X_u = X_raw.loc[keep].reset_index(drop=True)
    y_u = y_raw[keep]
    del df, X_raw, y_raw
    gc.collect()

    baseline_runs: list[dict[str, Any]] = []
    smote_runs: list[dict[str, Any]] = []

    for seed in RANDOM_SEEDS:
        X_tr_f, X_te, y_tr_f, y_te = train_test_split(X_u, y_u, test_size=0.20, stratify=y_u, random_state=seed)
        X_tr, X_val, y_tr, y_val = train_test_split(X_tr_f, y_tr_f, test_size=0.20, stratify=y_tr_f, random_state=seed)

        imp = SimpleImputer(strategy="median")
        scl = StandardScaler()
        X_tr_sc = scl.fit_transform(imp.fit_transform(X_tr)).astype(np.float32)
        X_val_sc = scl.transform(imp.transform(X_val)).astype(np.float32)
        X_te_sc = scl.transform(imp.transform(X_te)).astype(np.float32)

        # A. Baseline (unaugmented)
        tb = time.perf_counter()
        clf_b = XGBClassifier(
            n_estimators=250, max_depth=6, learning_rate=0.08, min_child_weight=3,
            subsample=0.85, colsample_bytree=0.85, gamma=0.1, reg_alpha=0.1, reg_lambda=2.0,
            objective="multi:softprob", eval_metric="mlogloss", early_stopping_rounds=20,
            tree_method="hist", n_jobs=2, random_state=seed,
        )
        clf_b.fit(X_tr_sc, y_tr, eval_set=[(X_val_sc, y_val)], verbose=False)
        res_b = eval_split(y_te, clf_b.predict(X_te_sc), class_names, benign_idx)
        res_b["train_time_s"] = round(time.perf_counter() - tb, 2)
        res_b["rss_mb"] = current_rss_mb()
        baseline_runs.append(res_b)

        # B. SMOTE (strictly on X_tr_sc only; val and test untouched)
        ts = time.perf_counter()
        synth_X_parts = [X_tr_sc]
        synth_y_parts = [y_tr]
        generated_counts: dict[str, int] = {}
        nn_dists: dict[str, float] = {}
        for cls_name in MINORITY_TARGETS:
            c_idx = class_names.index(cls_name)
            cls_rows = X_tr_sc[y_tr == c_idx]
            n_gen = max(0, TARGET_MIN_SAMPLES - len(cls_rows))
            if n_gen > 0 and len(cls_rows) >= 2:
                sx, mdist = generate_smote_samples(cls_rows, n_gen, seed=seed + c_idx)
                assert np.isfinite(sx).all(), f"Non-finite SMOTE samples for {cls_name}"
                synth_X_parts.append(sx)
                synth_y_parts.append(np.full(len(sx), c_idx, dtype=y_tr.dtype))
                generated_counts[cls_name] = int(len(sx))
                nn_dists[cls_name] = mdist
            else:
                generated_counts[cls_name] = 0

        X_tr_smote = np.vstack(synth_X_parts)
        y_tr_smote = np.concatenate(synth_y_parts)

        clf_s = XGBClassifier(
            n_estimators=250, max_depth=6, learning_rate=0.08, min_child_weight=3,
            subsample=0.85, colsample_bytree=0.85, gamma=0.1, reg_alpha=0.1, reg_lambda=2.0,
            objective="multi:softprob", eval_metric="mlogloss", early_stopping_rounds=20,
            tree_method="hist", n_jobs=2, random_state=seed,
        )
        clf_s.fit(X_tr_smote, y_tr_smote, eval_set=[(X_val_sc, y_val)], verbose=False)
        res_s = eval_split(y_te, clf_s.predict(X_te_sc), class_names, benign_idx)
        res_s["train_time_s"] = round(time.perf_counter() - ts, 2)
        res_s["rss_mb"] = current_rss_mb()
        res_s["generated_counts"] = generated_counts
        res_s["total_synthetic_rows"] = int(sum(generated_counts.values()))
        res_s["synthetic_mean_nn_l2_dist"] = nn_dists
        smote_runs.append(res_s)
        print(
            f"  Seed {seed}: base_mf1={res_b['macro_f1']} base_fpr={res_b['benign_fpr']} | "
            f"smote_mf1={res_s['macro_f1']} smote_fpr={res_s['benign_fpr']} (+{res_s['total_synthetic_rows']} synth)",
            flush=True,
        )

    sha_after = assert_production_model_intact()
    out = {
        "elapsed_s": round(time.perf_counter() - t0, 2),
        "active_model_sha256_before": sha_before,
        "active_model_sha256_after": sha_after,
        "seeds": RANDOM_SEEDS,
        "dataset_rows_dedup": int(len(X_u)),
        "baseline_summary": aggregate_seeds(baseline_runs),
        "smote_summary": aggregate_seeds(smote_runs),
        "baseline_runs": baseline_runs,
        "smote_runs": smote_runs,
        "ctgan_status": {
            "executed": False,
            "reason": "Optional CTGAN skipped: ctgan, sdv, and torch packages are not installed and 8 GB RAM budget limits deep tabular GAN training.",
        },
    }
    out_path = RESULTS_DIR / "phase1_augmentation_results.json"
    out_path.write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(f"Wrote {out_path}", flush=True)


if __name__ == "__main__":
    main()
