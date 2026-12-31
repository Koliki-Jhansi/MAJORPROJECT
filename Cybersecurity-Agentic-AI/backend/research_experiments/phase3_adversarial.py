"""Phase 3: Offline Adversarial Robustness Evaluation for XGBoost.

Tests validity-constrained perturbations on network flow features:
- Preserves active_model.joblib untouched (read-only).
- Never alters immutable/categorical/flag-consistency or Destination Port features.
- Clamps perturbed raw features to valid non-negative ranges.
- Compares original active_model vs an offline adversarially augmented experimental
  XGBoost model (saved only in research_experiments/artifacts/, never activated).
"""

from __future__ import annotations

import gc
import json
from pathlib import Path
import sys
import time
from typing import Any

import joblib
import numpy as np
from sklearn.impute import SimpleImputer
from sklearn.metrics import accuracy_score, precision_recall_fscore_support
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder, StandardScaler
from xgboost import XGBClassifier

EXP_DIR = Path(__file__).resolve().parent
BACKEND_DIR = EXP_DIR.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from ml.predict import load_trained_bundle
from ml.preprocessing import load_csv_datasets_stratified
from research_experiments.exp_config import (
    ARTIFACTS_DIR,
    PREPARED_CSV,
    RESULTS_DIR,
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


def perturb_validity_constrained(
    X_sc: np.ndarray,
    y: np.ndarray,
    target_benign_centroid_sc: np.ndarray,
    target_attack_centroid_sc: np.ndarray,
    mutable_mask: np.ndarray,
    eps: float,
    scaler: StandardScaler,
    raw_mins: np.ndarray,
) -> tuple[np.ndarray, float]:
    """Perturb mutable features toward opposite class centroid with valid raw-space clamping."""
    dirs = np.where(
        (y != 0)[:, None],
        target_benign_centroid_sc[None, :] - X_sc,
        target_attack_centroid_sc[None, :] - X_sc,
    )
    norms = np.linalg.norm(dirs, axis=1, keepdims=True)
    norms = np.where(norms > 1e-8, norms, 1.0)
    step_sc = eps * (dirs / norms) * mutable_mask[None, :]
    X_pert_sc = X_sc + step_sc

    # Project back to raw space to enforce non-negative / valid lower bounds, then re-scale
    X_pert_raw = scaler.inverse_transform(X_pert_sc)
    X_pert_raw = np.maximum(X_pert_raw, raw_mins[None, :])
    X_pert_sc_valid = scaler.transform(X_pert_raw).astype(np.float32)
    actual_l2 = float(np.mean(np.linalg.norm(X_pert_sc_valid - X_sc, axis=1)))
    return X_pert_sc_valid, round(actual_l2, 6)


def eval_adv(
    model: XGBClassifier,
    X_clean_sc: np.ndarray,
    X_pert_sc: np.ndarray,
    y: np.ndarray,
    benign_idx: int,
) -> dict[str, Any]:
    p_clean = model.predict(X_clean_sc)
    p_pert = model.predict(X_pert_sc)

    clean_acc = float(accuracy_score(y, p_clean))
    pert_acc = float(accuracy_score(y, p_pert))
    _, _, clean_mf1, _ = precision_recall_fscore_support(y, p_clean, average="macro", zero_division=0)
    _, _, pert_mf1, _ = precision_recall_fscore_support(y, p_pert, average="macro", zero_division=0)

    mal_correctly_detected = (y != benign_idx) & (p_clean != benign_idx)
    evaded = mal_correctly_detected & (p_pert == benign_idx)
    evasion_rate = float(np.sum(evaded) / max(1, np.sum(mal_correctly_detected)))

    ben_mask = y == benign_idx
    pert_benign_fpr = float(np.sum((p_pert != benign_idx) & ben_mask) / max(1, np.sum(ben_mask)))

    return {
        "clean_accuracy": round(clean_acc, 6),
        "perturbed_accuracy": round(pert_acc, 6),
        "accuracy_drop": round(clean_acc - pert_acc, 6),
        "clean_macro_f1": round(float(clean_mf1), 6),
        "perturbed_macro_f1": round(float(pert_mf1), 6),
        "macro_f1_drop": round(float(clean_mf1) - float(pert_mf1), 6),
        "malicious_detected_clean": int(np.sum(mal_correctly_detected)),
        "evaded_to_benign": int(np.sum(evaded)),
        "evasion_success_rate": round(evasion_rate, 6),
        "perturbed_benign_fpr": round(pert_benign_fpr, 6),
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

    df, _ = load_csv_datasets_stratified(PREPARED_CSV, target_column="Label", max_rows=60000)
    X_raw = df[feature_cols].replace([np.inf, -np.inf], np.nan).astype(np.float32)
    y_raw = le.transform(df["Label"].astype(str).str.strip())
    del df
    gc.collect()

    X_tr, X_te, y_tr, y_te = train_test_split(X_raw, y_raw, test_size=0.20, stratify=y_raw, random_state=42)
    # Use a 2,500-row stratified test subset for adversarial sweeps
    _, X_eval, _, y_eval = train_test_split(X_te, y_te, test_size=min(2500, len(X_te) - 1), stratify=y_te, random_state=42)

    X_tr_act_sc = act_scl.transform(act_imp.transform(X_tr)).astype(np.float32)
    X_ev_act_sc = act_scl.transform(act_imp.transform(X_eval)).astype(np.float32)
    raw_mins = np.nanmin(X_tr.to_numpy(dtype=np.float32), axis=0)
    raw_mins = np.where(np.isfinite(raw_mins), np.maximum(0.0, raw_mins), 0.0)

    benign_centroid = np.mean(X_tr_act_sc[y_tr == benign_idx], axis=0)
    attack_centroid = np.mean(X_tr_act_sc[y_tr != benign_idx], axis=0)

    all_mutable_mask = np.array([c not in IMMUTABLE_OR_FLAG_FEATURES for c in feature_cols], dtype=np.float32)
    timing_mask = np.array([c in TIMING_SIZE_FEATURES for c in feature_cols], dtype=np.float32)

    # Train offline adversarially augmented experimental model (separate scaler/imputer on X_tr)
    imp_adv = SimpleImputer(strategy="median")
    scl_adv = StandardScaler()
    X_tr_adv_base = scl_adv.fit_transform(imp_adv.fit_transform(X_tr)).astype(np.float32)
    X_ev_adv_base = scl_adv.transform(imp_adv.transform(X_eval)).astype(np.float32)
    ben_c_adv = np.mean(X_tr_adv_base[y_tr == benign_idx], axis=0)
    atk_c_adv = np.mean(X_tr_adv_base[y_tr != benign_idx], axis=0)
    X_tr_pert, _ = perturb_validity_constrained(
        X_tr_adv_base, y_tr, ben_c_adv, atk_c_adv, all_mutable_mask, eps=0.25, scaler=scl_adv, raw_mins=raw_mins
    )
    X_aug = np.vstack([X_tr_adv_base, X_tr_pert])
    y_aug = np.concatenate([y_tr, y_tr])

    clf_adv = XGBClassifier(
        n_estimators=200, max_depth=6, learning_rate=0.08, min_child_weight=3,
        subsample=0.85, colsample_bytree=0.85, objective="multi:softprob",
        eval_metric="mlogloss", tree_method="hist", n_jobs=2, random_state=42,
    )
    clf_adv.fit(X_aug, y_aug, verbose=False)
    adv_path = ARTIFACTS_DIR / "adv_augmented_xgb_experimental.joblib"
    joblib.dump({"model": clf_adv, "imputer": imp_adv, "scaler": scl_adv, "experimental_only": True}, adv_path)

    profiles = {
        "all_mutable_flow_features": all_mutable_mask,
        "timing_and_packet_size_only": timing_mask,
    }
    sweep_results: dict[str, Any] = {}
    for pname, mask in profiles.items():
        sweep_results[pname] = {}
        for eps in EPSILONS:
            Xp_act, l2_act = perturb_validity_constrained(
                X_ev_act_sc, y_eval, benign_centroid, attack_centroid, mask, eps, act_scl, raw_mins
            )
            Xp_adv, l2_adv = perturb_validity_constrained(
                X_ev_adv_base, y_eval, ben_c_adv, atk_c_adv, mask, eps, scl_adv, raw_mins
            )
            # Top shifted features causing flips on active model
            p_c = act_model.predict(X_ev_act_sc)
            p_p = act_model.predict(Xp_act)
            flipped = p_c != p_p
            top_flip_feats = []
            if np.any(flipped):
                mean_delta = np.mean(np.abs(Xp_act[flipped] - X_ev_act_sc[flipped]), axis=0)
                top_idx = np.argsort(mean_delta)[::-1][:5]
                top_flip_feats = [
                    {"feature": feature_cols[i], "mean_abs_scaled_delta": round(float(mean_delta[i]), 4)}
                    for i in top_idx
                ]
            sweep_results[pname][str(eps)] = {
                "mean_l2_magnitude": l2_act,
                "active_model": eval_adv(act_model, X_ev_act_sc, Xp_act, y_eval, benign_idx),
                "adv_augmented_experimental": eval_adv(clf_adv, X_ev_adv_base, Xp_adv, y_eval, benign_idx),
                "top_flip_features": top_flip_feats,
            }
            print(
                f"  [{pname}] eps={eps}: active_evasion={sweep_results[pname][str(eps)]['active_model']['evasion_success_rate']} "
                f"adv_aug_evasion={sweep_results[pname][str(eps)]['adv_augmented_experimental']['evasion_success_rate']}",
                flush=True,
            )

    sha_after = assert_production_model_intact()
    out = {
        "elapsed_s": round(time.perf_counter() - t0, 2),
        "active_model_sha256_before": sha_before,
        "active_model_sha256_after": sha_after,
        "experimental_adv_model_path": str(adv_path),
        "eval_rows": int(len(y_eval)),
        "results": sweep_results,
    }
    out_path = RESULTS_DIR / "phase3_adversarial_results.json"
    out_path.write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(f"Wrote {out_path}", flush=True)


if __name__ == "__main__":
    main()
