"""Phase 4: SHAP Explainability & Validation (Read-Only on Production Model).

Uses XGBoost's native exact TreeSHAP (pred_contribs=True) on active_model.joblib:
- Verifies exact 77-feature ordering.
- Global feature importance ranking + summary/bar plots.
- Local explanations for representative BENIGN, DDoS, PortScan, Web Attack flows.
- Faithfulness validation (top-k SHAP feature deletion vs random deletion).
- Stability validation (Spearman rank correlation across 3 disjoint subsamples).
"""

from __future__ import annotations

import gc
import json
from pathlib import Path
import sys
import time
from typing import Any

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder
import xgboost as xgb

EXP_DIR = Path(__file__).resolve().parent
BACKEND_DIR = EXP_DIR.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from ml.predict import load_trained_bundle
from ml.preprocessing import load_csv_datasets_stratified
from research_experiments.exp_config import (
    PLOTS_DIR,
    PREPARED_CSV,
    RESULTS_DIR,
    assert_production_model_intact,
    current_rss_mb,
)


def spearman_rank_corr(a: np.ndarray, b: np.ndarray) -> float:
    ra = np.argsort(np.argsort(a)).astype(np.float64)
    rb = np.argsort(np.argsort(b)).astype(np.float64)
    ra -= ra.mean()
    rb -= rb.mean()
    denom = np.sqrt(np.sum(ra ** 2) * np.sum(rb ** 2))
    return float(np.sum(ra * rb) / denom) if denom > 0 else 0.0


def main() -> None:
    sha_before = assert_production_model_intact()
    t0 = time.perf_counter()

    bundle = load_trained_bundle()
    feature_cols: list[str] = list(bundle["feature_columns"])
    le: LabelEncoder = bundle["label_encoder"]
    class_names = [str(c) for c in le.classes_]
    assert len(feature_cols) == 77 and len(class_names) == 15
    model = bundle["model"]
    booster = model.get_booster()

    df, _ = load_csv_datasets_stratified(PREPARED_CSV, target_column="Label", max_rows=20000)
    X_raw = df[feature_cols].replace([np.inf, -np.inf], np.nan).astype(np.float32)
    y_raw = le.transform(df["Label"].astype(str).str.strip())
    del df
    gc.collect()

    _, X_sample, _, y_sample = train_test_split(X_raw, y_raw, test_size=600, stratify=y_raw, random_state=42)
    X_sc = bundle["scaler"].transform(bundle["imputer"].transform(X_sample)).astype(np.float32)

    # Exact TreeSHAP contributions: shape (N, n_classes, 78)
    t_shap = time.perf_counter()
    dm = xgb.DMatrix(X_sc, feature_names=feature_cols)
    contribs = booster.predict(dm, pred_contribs=True)  # (600, 15, 78)
    shap_time_s = round(time.perf_counter() - t_shap, 3)

    probs = model.predict_proba(X_sc)
    pred_idx = np.argmax(probs, axis=1)

    # Global importance: mean |SHAP| for each sample's predicted class across 600 samples
    row_shap = np.array([contribs[i, pred_idx[i], :-1] for i in range(len(X_sc))], dtype=np.float32)
    global_imp = np.mean(np.abs(row_shap), axis=0)
    top20_idx = np.argsort(global_imp)[::-1][:20]
    global_ranking = [
        {"rank": r + 1, "feature": feature_cols[i], "mean_abs_shap": round(float(global_imp[i]), 6)}
        for r, i in enumerate(top20_idx)
    ]

    # Plot 1: Global Bar Plot
    fig, ax = plt.subplots(figsize=(9, 6))
    names_20 = [feature_cols[i] for i in top20_idx[::-1]]
    vals_20 = [float(global_imp[i]) for i in top20_idx[::-1]]
    ax.barh(names_20, vals_20, color="#2563eb")
    ax.set_xlabel("Mean |TreeSHAP value| (predicted class margin)")
    ax.set_title("Global SHAP Feature Importance (Top 20 of 77 Features)")
    plt.tight_layout()
    bar_plot_path = PLOTS_DIR / "shap_global_importance.png"
    fig.savefig(bar_plot_path, dpi=150)
    plt.close(fig)

    # Plot 2: Global Summary Dot Plot (Top 15)
    top15_idx = top20_idx[:15][::-1]
    fig, ax = plt.subplots(figsize=(9, 6))
    for pos, feat_i in enumerate(top15_idx):
        sv = row_shap[:, feat_i]
        fv = np.clip(X_sc[:, feat_i], -3.0, 3.0)
        jitter = np.random.default_rng(42 + pos).uniform(-0.22, 0.22, size=len(sv))
        sc = ax.scatter(sv, np.full_like(sv, pos) + jitter, c=fv, cmap="coolwarm", s=8, alpha=0.65)
    ax.set_yticks(range(len(top15_idx)))
    ax.set_yticklabels([feature_cols[i] for i in top15_idx])
    ax.axvline(0.0, color="gray", linestyle="--", linewidth=0.8)
    ax.set_xlabel("TreeSHAP value (impact on predicted class log-odds)")
    ax.set_title("SHAP Summary Plot (Top 15 Features, Color = Scaled Feature Value)")
    plt.colorbar(sc, ax=ax, label="Standardized feature value")
    plt.tight_layout()
    summary_plot_path = PLOTS_DIR / "shap_global_summary.png"
    fig.savefig(summary_plot_path, dpi=150)
    plt.close(fig)

    # Local explanations for representative classes
    local_targets = ["BENIGN", "DDoS", "PortScan", "Web Attack - Brute Force"]
    local_explanations: list[dict[str, Any]] = []
    fig, axes = plt.subplots(2, 2, figsize=(12, 8))
    for ax, tgt in zip(axes.flat, local_targets):
        t_idx = class_names.index(tgt)
        matches = np.where((y_sample == t_idx) & (pred_idx == t_idx))[0]
        if len(matches) == 0:
            matches = np.where(pred_idx == t_idx)[0]
        if len(matches) == 0:
            continue
        s_i = int(matches[0])
        sv = contribs[s_i, pred_idx[s_i], :-1]
        t8 = np.argsort(np.abs(sv))[::-1][:8]
        top_feats = [
            {
                "feature": feature_cols[j],
                "shap_value": round(float(sv[j]), 5),
                "direction": "positive" if sv[j] >= 0 else "negative",
            }
            for j in t8
        ]
        local_explanations.append(
            {
                "true_label": class_names[int(y_sample[s_i])],
                "predicted_label": class_names[int(pred_idx[s_i])],
                "predicted_probability": round(float(probs[s_i, pred_idx[s_i]]), 6),
                "top_contributing_features": top_feats,
            }
        )
        t8_rev = t8[::-1]
        colors = ["#dc2626" if sv[j] >= 0 else "#2563eb" for j in t8_rev]
        ax.barh([feature_cols[j] for j in t8_rev], [float(sv[j]) for j in t8_rev], color=colors)
        ax.axvline(0.0, color="gray", linewidth=0.8)
        ax.set_title(f"{class_names[int(pred_idx[s_i])]} (p={probs[s_i, pred_idx[s_i]]:.3f})")
    plt.tight_layout()
    local_plot_path = PLOTS_DIR / "shap_local_explanations.png"
    fig.savefig(local_plot_path, dpi=150)
    plt.close(fig)

    # Faithfulness validation: feature ablation (mask top-k SHAP vs random-k to 0.0 scaled median)
    base_probs = np.array([probs[i, pred_idx[i]] for i in range(len(X_sc))])
    faithfulness: dict[str, Any] = {}
    rng = np.random.default_rng(42)
    for k in [1, 3, 5, 10]:
        X_del_shap = X_sc.copy()
        for i in range(len(X_sc)):
            topk_i = np.argsort(np.abs(row_shap[i]))[::-1][:k]
            X_del_shap[i, topk_i] = 0.0
        p_shap = model.predict_proba(X_del_shap)
        drop_shap = float(np.mean(base_probs - np.array([p_shap[i, pred_idx[i]] for i in range(len(X_sc))])))

        X_del_rand = X_sc.copy()
        for i in range(len(X_sc)):
            rk = rng.choice(len(feature_cols), size=k, replace=False)
            X_del_rand[i, rk] = 0.0
        p_rand = model.predict_proba(X_del_rand)
        drop_rand = float(np.mean(base_probs - np.array([p_rand[i, pred_idx[i]] for i in range(len(X_sc))])))

        faithfulness[f"top_{k}"] = {
            "shap_ablation_prob_drop": round(drop_shap, 6),
            "random_ablation_prob_drop": round(drop_rand, 6),
            "faithfulness_ratio": round(drop_shap / max(1e-6, drop_rand), 3),
        }

    # Stability validation: Spearman correlation across 3 disjoint 200-flow subsamples
    g1 = np.mean(np.abs(row_shap[0:200]), axis=0)
    g2 = np.mean(np.abs(row_shap[200:400]), axis=0)
    g3 = np.mean(np.abs(row_shap[400:600]), axis=0)
    stability = {
        "spearman_s1_s2": round(spearman_rank_corr(g1, g2), 6),
        "spearman_s1_s3": round(spearman_rank_corr(g1, g3), 6),
        "spearman_s2_s3": round(spearman_rank_corr(g2, g3), 6),
    }

    sha_after = assert_production_model_intact()
    out = {
        "elapsed_s": round(time.perf_counter() - t0, 2),
        "shap_compute_s": shap_time_s,
        "rss_mb": current_rss_mb(),
        "active_model_sha256_before": sha_before,
        "active_model_sha256_after": sha_after,
        "sample_rows": int(len(X_sc)),
        "global_top20_ranking": global_ranking,
        "local_explanations": local_explanations,
        "faithfulness_ablation": faithfulness,
        "stability_spearman": stability,
        "plots": {
            "global_bar": str(bar_plot_path),
            "global_summary": str(summary_plot_path),
            "local_explanations": str(local_plot_path),
        },
    }
    out_path = RESULTS_DIR / "phase4_shap_results.json"
    out_path.write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(f"Wrote {out_path}", flush=True)


if __name__ == "__main__":
    main()
