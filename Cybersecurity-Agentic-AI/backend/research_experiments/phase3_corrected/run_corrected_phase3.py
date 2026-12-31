"""Corrected Phase 3 Adversarial Evaluation (Isolated, Fair, Fixed 15-Class Macro F1).

Preserves active_model.joblib, production code, database, and existing results.
- Reconstructs active_model's 160k training hashes and excludes all overlapping rows
  from evaluation (verifying 0 overlap with active_model AND 0 overlap with adv_model).
- Evaluates both models on the EXACT SAME raw flow records X_eval_raw and y_eval.
- Applies all perturbations in raw flow space so both models receive identical
  perturbed network flows (each transformed through its own imputer+scaler).
- Computes Macro F1 with explicit fixed 15-class labels=list(range(15)).
- Evaluates BOTH:
  1. Centroid-directed perturbations (seen during adv_model training at eps=0.25).
  2. Proportional/median-pull perturbations (UNSEEN perturbation family).
"""

from __future__ import annotations

import gc
import json
from pathlib import Path
import sys
import time
from typing import Any

import numpy as np
import pandas as pd
from sklearn.impute import SimpleImputer
from sklearn.metrics import accuracy_score, classification_report, precision_recall_fscore_support
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder, StandardScaler
from xgboost import XGBClassifier

P3_DIR = Path(__file__).resolve().parent
EXP_DIR = P3_DIR.parent
BACKEND_DIR = EXP_DIR.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from ml.predict import load_trained_bundle
from ml.preprocessing import load_csv_datasets_stratified
from research_experiments.exp_config import (
    PREPARED_CSV,
    assert_production_model_intact,
)

IMMUTABLE_OR_FLAG_FEATURES = {
    "Destination Port",
    "Fwd PSH Flags", "Bwd PSH Flags", "Fwd URG Flags", "Bwd URG Flags",
    "FIN Flag Count", "SYN Flag Count", "RST Flag Count", "PSH Flag Count",
    "ACK Flag Count", "URG Flag Count", "CWE Flag Count", "ECE Flag Count",
    "Fwd Avg Bytes/Bulk", "Fwd Avg Packets/Bulk", "Fwd Avg Bulk Rate",
    "Bwd Avg Bytes/Bulk", "Bwd Avg Packets/Bulk", "Bwd Avg Bulk Rate",
}

TIMING_SIZE_FEATURES = [
    "Flow Duration", "Flow IAT Mean", "Flow IAT Std", "Flow IAT Max",
    "Fwd IAT Mean", "Bwd IAT Mean", "Packet Length Mean", "Packet Length Std",
    "Average Packet Size", "Fwd Packet Length Mean", "Bwd Packet Length Mean",
    "Init_Win_bytes_forward",
]

EPSILONS = [0.05, 0.15, 0.30, 0.50]
UNSEEN_DELTAS = [0.10, 0.25, 0.50]


def raw_row_hashes(df_or_arr: pd.DataFrame | np.ndarray) -> set[bytes]:
    arr = df_or_arr.to_numpy(dtype=np.float32) if isinstance(df_or_arr, pd.DataFrame) else np.asarray(df_or_arr, dtype=np.float32)
    arr = np.nan_to_num(arr, nan=-999999.0)
    return {r.tobytes() for r in np.ascontiguousarray(arr)}


def perturb_centroid_raw(
    X_raw_df: pd.DataFrame,
    y: np.ndarray,
    ref_imputer: SimpleImputer,
    ref_scaler: StandardScaler,
    ben_centroid_sc: np.ndarray,
    atk_centroid_sc: np.ndarray,
    mutable_mask: np.ndarray,
    eps: float,
    raw_mins: np.ndarray,
    benign_idx: int,
) -> tuple[pd.DataFrame, float]:
    """Generate validity-constrained centroid-directed perturbations returned as raw DataFrame."""
    X_imp = ref_imputer.transform(X_raw_df)
    X_sc = ref_scaler.transform(X_imp).astype(np.float32)
    dirs = np.where(
        (y != benign_idx)[:, None],
        ben_centroid_sc[None, :] - X_sc,
        atk_centroid_sc[None, :] - X_sc,
    )
    norms = np.linalg.norm(dirs, axis=1, keepdims=True)
    norms = np.where(norms > 1e-8, norms, 1.0)
    X_pert_sc = X_sc + eps * (dirs / norms) * mutable_mask[None, :]

    X_pert_raw = ref_scaler.inverse_transform(X_pert_sc)
    X_pert_raw = np.maximum(X_pert_raw, raw_mins[None, :])
    # Preserve exact raw values on immutable features
    X_orig_imp = X_imp.copy()
    X_pert_raw = np.where(mutable_mask[None, :] > 0.5, X_pert_raw, X_orig_imp)

    X_pert_sc_check = ref_scaler.transform(X_pert_raw).astype(np.float32)
    mean_l2 = float(np.mean(np.linalg.norm(X_pert_sc_check - X_sc, axis=1)))
    return pd.DataFrame(X_pert_raw.astype(np.float32), columns=X_raw_df.columns), round(mean_l2, 6)


def perturb_proportional_median_pull_raw(
    X_raw_df: pd.DataFrame,
    y: np.ndarray,
    ref_imputer: SimpleImputer,
    ref_scaler: StandardScaler,
    benign_medians_raw: np.ndarray,
    attack_medians_raw: np.ndarray,
    mutable_mask: np.ndarray,
    delta: float,
    raw_mins: np.ndarray,
    benign_idx: int,
    seed: int = 42,
) -> tuple[pd.DataFrame, float]:
    """Unseen perturbation family: convex pull toward opposite-class raw median + jitter."""
    rng = np.random.default_rng(seed)
    X_imp = ref_imputer.transform(X_raw_df).astype(np.float32)
    X_sc_orig = ref_scaler.transform(X_imp).astype(np.float32)

    target_raw = np.where(
        (y != benign_idx)[:, None],
        benign_medians_raw[None, :],
        attack_medians_raw[None, :],
    )
    jitter = rng.uniform(0.85, 1.15, size=X_imp.shape).astype(np.float32)
    alpha = np.clip(delta * jitter, 0.0, 0.95)
    X_pert_raw = X_imp + alpha * (target_raw - X_imp) * mutable_mask[None, :]
    X_pert_raw = np.maximum(X_pert_raw, raw_mins[None, :])
    X_pert_raw = np.where(mutable_mask[None, :] > 0.5, X_pert_raw, X_imp)

    X_pert_sc = ref_scaler.transform(X_pert_raw).astype(np.float32)
    mean_l2 = float(np.mean(np.linalg.norm(X_pert_sc - X_sc_orig, axis=1)))
    return pd.DataFrame(X_pert_raw.astype(np.float32), columns=X_raw_df.columns), round(mean_l2, 6)


def compute_fixed15_metrics(
    y_true: np.ndarray,
    p_pred: np.ndarray,
    class_names: list[str],
    benign_idx: int,
    include_per_class: bool = False,
) -> dict[str, Any]:
    """Compute Accuracy, fixed 15-class Macro F1, Weighted F1, BENIGN FPR, and optional per-class."""
    fixed_labels = list(range(len(class_names)))
    acc = float(accuracy_score(y_true, p_pred))
    _, _, mf1, _ = precision_recall_fscore_support(
        y_true, p_pred, labels=fixed_labels, average="macro", zero_division=0
    )
    _, _, wf1, _ = precision_recall_fscore_support(
        y_true, p_pred, labels=fixed_labels, average="weighted", zero_division=0
    )
    b_mask = y_true == benign_idx
    b_tot = int(np.sum(b_mask))
    b_fp = int(np.sum((p_pred != benign_idx) & b_mask))
    b_fpr = float(b_fp / b_tot) if b_tot > 0 else 0.0

    out: dict[str, Any] = {
        "accuracy": round(acc, 6),
        "macro_f1_15class": round(float(mf1), 6),
        "weighted_f1": round(float(wf1), 6),
        "benign_fp": b_fp,
        "benign_total": b_tot,
        "benign_fpr": round(b_fpr, 6),
    }
    if include_per_class:
        rep = classification_report(
            y_true, p_pred, labels=fixed_labels, target_names=class_names, output_dict=True, zero_division=0
        )
        out["per_class"] = {
            c: {
                "precision": round(float(rep[c]["precision"]), 4),
                "recall": round(float(rep[c]["recall"]), 4),
                "f1": round(float(rep[c]["f1-score"]), 4),
                "support": int(rep[c]["support"]),
            }
            for c in class_names
        }
    return out


def eval_clean_vs_perturbed(
    model: XGBClassifier,
    imputer: SimpleImputer,
    scaler: StandardScaler,
    X_clean_raw: pd.DataFrame,
    X_pert_raw: pd.DataFrame,
    y_true: np.ndarray,
    class_names: list[str],
    benign_idx: int,
) -> dict[str, Any]:
    p_clean = model.predict(scaler.transform(imputer.transform(X_clean_raw)).astype(np.float32))
    p_pert = model.predict(scaler.transform(imputer.transform(X_pert_raw)).astype(np.float32))

    c_m = compute_fixed15_metrics(y_true, p_clean, class_names, benign_idx)
    p_m = compute_fixed15_metrics(y_true, p_pert, class_names, benign_idx)

    mal_clean = (y_true != benign_idx) & (p_clean != benign_idx)
    evaded = mal_clean & (p_pert == benign_idx)
    evasion_rate = float(np.sum(evaded) / max(1, np.sum(mal_clean)))

    return {
        "clean_accuracy": c_m["accuracy"],
        "clean_macro_f1": c_m["macro_f1_15class"],
        "clean_weighted_f1": c_m["weighted_f1"],
        "clean_benign_fpr": c_m["benign_fpr"],
        "perturbed_accuracy": p_m["accuracy"],
        "perturbed_macro_f1": p_m["macro_f1_15class"],
        "perturbed_weighted_f1": p_m["weighted_f1"],
        "perturbed_benign_fpr": p_m["benign_fpr"],
        "abs_macro_f1_change": round(p_m["macro_f1_15class"] - c_m["macro_f1_15class"], 6),
        "malicious_detected_clean": int(np.sum(mal_clean)),
        "evaded_to_benign": int(np.sum(evaded)),
        "evasion_rate": round(evasion_rate, 6),
    }


def main() -> None:
    sha_before = assert_production_model_intact()
    t0 = time.perf_counter()

    bundle = load_trained_bundle()
    feature_cols: list[str] = list(bundle["feature_columns"])
    le: LabelEncoder = bundle["label_encoder"]
    class_names = [str(c) for c in le.classes_]
    benign_idx = class_names.index("BENIGN")
    act_model = bundle["model"]
    act_imp = bundle["imputer"]
    act_scl = bundle["scaler"]

    # 1. Reconstruct active_model's 160k training hashes to eliminate overlap
    print("Step 1: Reconstructing active_model 160k training hashes...", flush=True)
    df_200k, _ = load_csv_datasets_stratified(PREPARED_CSV, target_column="Label", max_rows=200000)
    X_200 = df_200k[feature_cols].replace([np.inf, -np.inf], np.nan).astype(np.float32)
    y_200 = le.transform(df_200k["Label"].astype(str).str.strip())
    X_160_tr, _, _, _ = train_test_split(X_200, y_200, test_size=0.20, stratify=y_200, random_state=42)
    active_train_hashes = raw_row_hashes(X_160_tr)
    del df_200k, X_200, y_200, X_160_tr
    gc.collect()

    # 2. Build duplicate-aware, disjoint train_adv (48k) and eval (3,000) from non-active-train rows
    print("Step 2: Sampling fresh rows & excluding all active_model 160k training hashes...", flush=True)
    df_pool, _ = load_csv_datasets_stratified(PREPARED_CSV, target_column="Label", max_rows=260000)
    X_pool = df_pool[feature_cols].replace([np.inf, -np.inf], np.nan).astype(np.float32)
    y_pool = le.transform(df_pool["Label"].astype(str).str.strip())
    del df_pool
    gc.collect()

    # Deduplicate pool on 77 features
    dedup_mask = ~X_pool.duplicated(keep="first").to_numpy()
    X_pool = X_pool.loc[dedup_mask].reset_index(drop=True)
    y_pool = y_pool[dedup_mask]

    # Separate rows that do NOT overlap active_model's 160k training set for untouched eval
    pool_hashes = [r.tobytes() for r in np.ascontiguousarray(np.nan_to_num(X_pool.to_numpy(dtype=np.float32), nan=-999999.0))]
    non_active_mask = np.array([h not in active_train_hashes for h in pool_hashes], dtype=bool)

    X_non_act = X_pool.loc[non_active_mask].reset_index(drop=True)
    y_non_act = y_pool[non_active_mask]

    # Take 3,000 stratified evaluation rows from X_non_act (0 overlap with active_model 160k!)
    X_rem, X_eval_raw, y_rem, y_eval = train_test_split(
        X_non_act, y_non_act, test_size=min(3000, len(X_non_act) // 2), stratify=y_non_act, random_state=42
    )
    X_eval_raw = X_eval_raw.reset_index(drop=True)

    # Train adv_augmented_exp strictly on X_rem (capped at 48,000 rows, completely disjoint from X_eval_raw)
    if len(X_rem) > 48000:
        _, X_tr_adv, _, y_tr_adv = train_test_split(X_rem, y_rem, test_size=48000, stratify=y_rem, random_state=42)
    else:
        X_tr_adv, y_tr_adv = X_rem, y_rem
    X_tr_adv = X_tr_adv.reset_index(drop=True)

    eval_hashes = raw_row_hashes(X_eval_raw)
    adv_tr_hashes = raw_row_hashes(X_tr_adv)
    overlap_audit = {
        "eval_rows": int(len(X_eval_raw)),
        "adv_train_rows": int(len(X_tr_adv)),
        "eval_vs_active_160k_overlap": int(sum(1 for h in eval_hashes if h in active_train_hashes)),
        "eval_vs_adv_train_overlap": int(sum(1 for h in eval_hashes if h in adv_tr_hashes)),
    }
    print("Overlap audit:", overlap_audit, flush=True)

    del X_pool, y_pool, X_non_act, y_non_act, X_rem, y_rem, active_train_hashes, eval_hashes, adv_tr_hashes
    gc.collect()

    # 3. Train adv_augmented_experimental on X_tr_adv with centroid perturbations (eps=0.25)
    print("Step 3: Training offline adv_augmented_experimental on disjoint X_tr_adv...", flush=True)
    imp_adv = SimpleImputer(strategy="median")
    scl_adv = StandardScaler()
    X_tr_adv_sc = scl_adv.fit_transform(imp_adv.fit_transform(X_tr_adv)).astype(np.float32)

    raw_mins = np.nanmin(X_tr_adv.to_numpy(dtype=np.float32), axis=0)
    raw_mins = np.where(np.isfinite(raw_mins), np.maximum(0.0, raw_mins), 0.0)
    all_mutable_mask = np.array([c not in IMMUTABLE_OR_FLAG_FEATURES for c in feature_cols], dtype=np.float32)
    timing_mask = np.array([c in TIMING_SIZE_FEATURES for c in feature_cols], dtype=np.float32)

    ben_c_adv = np.mean(X_tr_adv_sc[y_tr_adv == benign_idx], axis=0)
    atk_c_adv = np.mean(X_tr_adv_sc[y_tr_adv != benign_idx], axis=0)
    X_tr_pert_raw, _ = perturb_centroid_raw(
        X_tr_adv, y_tr_adv, imp_adv, scl_adv, ben_c_adv, atk_c_adv, all_mutable_mask, 0.25, raw_mins, benign_idx
    )
    X_tr_pert_sc = scl_adv.transform(imp_adv.transform(X_tr_pert_raw)).astype(np.float32)
    clf_adv = XGBClassifier(
        n_estimators=200, max_depth=6, learning_rate=0.08, min_child_weight=3,
        subsample=0.85, colsample_bytree=0.85, objective="multi:softprob",
        eval_metric="mlogloss", tree_method="hist", n_jobs=2, random_state=42,
    )
    clf_adv.fit(np.vstack([X_tr_adv_sc, X_tr_pert_sc]), np.concatenate([y_tr_adv, y_tr_adv]), verbose=False)

    # 4. Clean baseline evaluation with fixed 15-class labels + per-class metrics
    p_act_clean = act_model.predict(act_scl.transform(act_imp.transform(X_eval_raw)).astype(np.float32))
    p_adv_clean = clf_adv.predict(scl_adv.transform(imp_adv.transform(X_eval_raw)).astype(np.float32))
    clean_baselines = {
        "active_model": compute_fixed15_metrics(y_eval, p_act_clean, class_names, benign_idx, include_per_class=True),
        "adv_augmented_experimental": compute_fixed15_metrics(y_eval, p_adv_clean, class_names, benign_idx, include_per_class=True),
    }

    # Reference stats for raw-space perturbation generation (computed from X_tr_adv, never X_eval)
    X_tr_imp_raw = imp_adv.transform(X_tr_adv).astype(np.float32)
    ben_med_raw = np.median(X_tr_imp_raw[y_tr_adv == benign_idx], axis=0)
    atk_med_raw = np.median(X_tr_imp_raw[y_tr_adv != benign_idx], axis=0)

    # 5. Evaluate Family 1 (Centroid-Directed, seen in adv training)
    print("Step 4: Evaluating Family 1 (Centroid-Directed) & Family 2 (Unseen Proportional Median-Pull)...", flush=True)
    family1_results: dict[str, Any] = {}
    for pname, mask in [("all_mutable_flow_features", all_mutable_mask), ("timing_and_packet_size_only", timing_mask)]:
        family1_results[pname] = {}
        for eps in EPSILONS:
            Xp_raw, mean_l2 = perturb_centroid_raw(
                X_eval_raw, y_eval, imp_adv, scl_adv, ben_c_adv, atk_c_adv, mask, eps, raw_mins, benign_idx
            )
            family1_results[pname][str(eps)] = {
                "mean_l2_scaled": mean_l2,
                "active_model": eval_clean_vs_perturbed(act_model, act_imp, act_scl, X_eval_raw, Xp_raw, y_eval, class_names, benign_idx),
                "adv_augmented_experimental": eval_clean_vs_perturbed(clf_adv, imp_adv, scl_adv, X_eval_raw, Xp_raw, y_eval, class_names, benign_idx),
            }

    # 6. Evaluate Family 2 (Unseen Proportional Median-Pull + Jitter)
    family2_results: dict[str, Any] = {}
    for pname, mask in [("all_mutable_flow_features", all_mutable_mask), ("timing_and_packet_size_only", timing_mask)]:
        family2_results[pname] = {}
        for delta in UNSEEN_DELTAS:
            Xp_raw, mean_l2 = perturb_proportional_median_pull_raw(
                X_eval_raw, y_eval, imp_adv, scl_adv, ben_med_raw, atk_med_raw, mask, delta, raw_mins, benign_idx, seed=42
            )
            family2_results[pname][str(delta)] = {
                "mean_l2_scaled": mean_l2,
                "active_model": eval_clean_vs_perturbed(act_model, act_imp, act_scl, X_eval_raw, Xp_raw, y_eval, class_names, benign_idx),
                "adv_augmented_experimental": eval_clean_vs_perturbed(clf_adv, imp_adv, scl_adv, X_eval_raw, Xp_raw, y_eval, class_names, benign_idx),
            }

    sha_after = assert_production_model_intact()
    out = {
        "elapsed_s": round(time.perf_counter() - t0, 2),
        "active_model_sha256_before": sha_before,
        "active_model_sha256_after": sha_after,
        "overlap_audit": overlap_audit,
        "clean_baselines": clean_baselines,
        "family1_centroid_directed_seen_in_adv_train": family1_results,
        "family2_proportional_median_pull_unseen": family2_results,
    }
    out_path = P3_DIR / "corrected_phase3_results.json"
    out_path.write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(f"Wrote {out_path}", flush=True)


if __name__ == "__main__":
    main()
