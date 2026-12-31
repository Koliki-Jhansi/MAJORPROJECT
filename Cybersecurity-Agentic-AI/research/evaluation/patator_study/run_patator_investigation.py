"""Focused Unseen-Day & Patator Generalization Investigation.

Preserves active_model.joblib, experimental models, and PostgreSQL 19 untouched.
Never uses the untouched Tuesday test set for training or tuning.

Outputs:
- research/evaluation/patator_study/patator_investigation_results.json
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
from sklearn.feature_selection import f_classif
from sklearn.impute import SimpleImputer
from sklearn.metrics import accuracy_score, confusion_matrix, precision_recall_fscore_support
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder, StandardScaler
from xgboost import XGBClassifier

ROOT_DIR = Path(r"C:\Users\kolik\OneDrive\Documents\Major\Cybersecurity-Agentic-AI")
BACKEND_DIR = ROOT_DIR / "backend"
sys.path.insert(0, str(BACKEND_DIR))

from ml.predict import load_trained_bundle
from ml.preprocessing import load_csv_datasets_stratified

OUT_DIR = ROOT_DIR / "research" / "evaluation" / "patator_study"
OUT_DIR.mkdir(parents=True, exist_ok=True)
PREPARED_CSV = BACKEND_DIR / "dataset" / "prepared" / "cicids2017_prepared.csv"
RAW_CVE_DIR = BACKEND_DIR / "dataset" / "MachineLearningCVE"

CAND1_PARAMS: dict[str, Any] = {
    "n_estimators": 300,
    "max_depth": 6,
    "learning_rate": 0.08,
    "min_child_weight": 3,
    "subsample": 0.85,
    "colsample_bytree": 0.85,
    "gamma": 0.1,
    "reg_alpha": 0.1,
    "reg_lambda": 2.0,
}


def normalize_raw_labels(lbl_series: pd.Series) -> pd.Series:
    return (
        lbl_series.astype(str)
        .str.strip()
        .replace(
            {
                "Web Attack ï¿½ Brute Force": "Web Attack - Brute Force",
                "Web Attack ï¿½ XSS": "Web Attack - XSS",
                "Web Attack ï¿½ Sql Injection": "Web Attack - Sql Injection",
            }
        )
    )


def eval_tuesday_subset(
    yt_str: np.ndarray,
    yp_str: np.ndarray,
) -> dict[str, Any]:
    """Evaluate on Tuesday test set (BENIGN, FTP-Patator, SSH-Patator) + Other_Attack bucket."""
    focus_labels = ["BENIGN", "FTP-Patator", "SSH-Patator"]
    yp_mapped = np.where(np.isin(yp_str, focus_labels), yp_str, "Other_Attack")
    cm_labels = ["BENIGN", "FTP-Patator", "SSH-Patator", "Other_Attack"]
    cm = confusion_matrix(yt_str, yp_mapped, labels=cm_labels).tolist()

    acc = float(accuracy_score(yt_str, yp_str))
    b_mask = yt_str == "BENIGN"
    b_tot = int(np.sum(b_mask))
    b_fp = int(np.sum((yp_str != "BENIGN") & b_mask))
    b_fpr = float(b_fp / b_tot) if b_tot > 0 else 0.0

    p, r, f1, sup = precision_recall_fscore_support(
        yt_str, yp_str, labels=focus_labels, average=None, zero_division=0
    )
    per_class = {
        lbl: {
            "precision": round(float(p[i]), 4),
            "recall": round(float(r[i]), 4),
            "f1": round(float(f1[i]), 4),
            "support": int(sup[i]),
        }
        for i, lbl in enumerate(focus_labels)
    }
    return {
        "total_rows": int(len(yt_str)),
        "accuracy": round(acc, 6),
        "benign_total": b_tot,
        "benign_fp": b_fp,
        "benign_fpr": round(b_fpr, 6),
        "per_class": per_class,
        "confusion_matrix_labels": cm_labels,
        "confusion_matrix": cm,
    }


def main() -> None:
    t0 = time.perf_counter()
    active_bundle = load_trained_bundle()
    feature_cols: list[str] = list(active_bundle["feature_columns"])
    active_le: LabelEncoder = active_bundle["label_encoder"]
    class_names = [str(c) for c in active_le.classes_]

    # -------------------------------------------------------------------------
    # 1. Inspect Tuesday CSV: missing/inf, duplicates, Patator vs BENIGN overlap
    # -------------------------------------------------------------------------
    print("Step 1: Auditing Tuesday-WorkingHours.pcap_ISCX.csv (77 features)...", flush=True)
    tue_df = pd.read_csv(RAW_CVE_DIR / "Tuesday-WorkingHours.pcap_ISCX.csv", low_memory=False, encoding="latin1")
    tue_df.columns = [c.strip() for c in tue_df.columns]
    tue_lbl = normalize_raw_labels(tue_df["Label"])
    tue_X_raw = tue_df[feature_cols].copy()

    nan_counts = int(tue_X_raw.isna().sum().sum())
    inf_counts = int(np.isinf(tue_X_raw.to_numpy(dtype=np.float64)).sum())
    tue_X_clean = tue_X_raw.replace([np.inf, -np.inf], np.nan).astype(np.float32)

    # Duplicate audit per class & cross-class conflict
    tue_chk = tue_X_clean.copy()
    tue_chk["_lbl"] = tue_lbl.to_numpy()
    total_dups = int(tue_X_clean.duplicated(keep="first").sum())
    ftp_mask = tue_lbl == "FTP-Patator"
    ssh_mask = tue_lbl == "SSH-Patator"
    ben_mask = tue_lbl == "BENIGN"

    ftp_unique = int((~tue_X_clean.loc[ftp_mask].duplicated(keep="first")).sum())
    ssh_unique = int((~tue_X_clean.loc[ssh_mask].duplicated(keep="first")).sum())
    ben_unique = int((~tue_X_clean.loc[ben_mask].duplicated(keep="first")).sum())

    # Cross-class overlap between Patator and BENIGN on exact 77 features
    ben_hashes = {r.tobytes() for r in np.ascontiguousarray(tue_X_clean.loc[ben_mask].fillna(-999999.0).to_numpy(dtype=np.float32))}
    ftp_in_ben = int(sum(1 for r in np.ascontiguousarray(tue_X_clean.loc[ftp_mask].fillna(-999999.0).to_numpy(dtype=np.float32)) if r.tobytes() in ben_hashes))
    ssh_in_ben = int(sum(1 for r in np.ascontiguousarray(tue_X_clean.loc[ssh_mask].fillna(-999999.0).to_numpy(dtype=np.float32)) if r.tobytes() in ben_hashes))

    tuesday_audit = {
        "total_rows": int(len(tue_df)),
        "class_counts": {k: int(v) for k, v in tue_lbl.value_counts().items()},
        "nan_cells_raw": nan_counts,
        "inf_cells_raw": inf_counts,
        "exact_77feat_duplicates_total": total_dups,
        "distinct_flows": {
            "BENIGN": ben_unique,
            "FTP-Patator": ftp_unique,
            "SSH-Patator": ssh_unique,
        },
        "exact_patator_vs_benign_feature_overlaps": {
            "FTP-Patator_matching_BENIGN": ftp_in_ben,
            "SSH-Patator_matching_BENIGN": ssh_in_ben,
        },
    }
    del tue_df, tue_X_raw, tue_chk, ben_hashes
    gc.collect()

    # -------------------------------------------------------------------------
    # 2. Create STRICT UNTOUCHED Tuesday Test Set (30% stratified) & Tue Train (70%)
    # -------------------------------------------------------------------------
    print("Step 2: Splitting Tuesday into 70% train-pool / 30% untouched holdout test...", flush=True)
    tue_y_np = tue_lbl.to_numpy()
    X_tue_tr_raw, X_tue_test_raw, y_tue_tr_str, y_tue_test_str = train_test_split(
        tue_X_clean, tue_y_np, test_size=0.30, stratify=tue_y_np, random_state=42
    )
    del tue_X_clean, tue_lbl, tue_y_np
    gc.collect()

    # -------------------------------------------------------------------------
    # 3. Feature distribution & top distinguishing features (TRAINING DATA ONLY)
    # -------------------------------------------------------------------------
    print("Step 3: Identifying top distinguishing features on Tuesday training split only...", flush=True)
    imp_f = SimpleImputer(strategy="median")
    X_tue_tr_imp = imp_f.fit_transform(X_tue_tr_raw)
    is_pat_tr = np.isin(y_tue_tr_str, ["FTP-Patator", "SSH-Patator"]).astype(int)
    f_vals, p_vals = f_classif(X_tue_tr_imp, is_pat_tr)
    f_vals = np.nan_to_num(f_vals, nan=0.0, posinf=0.0, neginf=0.0)
    top_idx = np.argsort(f_vals)[::-1][:15]
    top_features = []
    for idx in top_idx:
        col = feature_cols[idx]
        col_vals = X_tue_tr_imp[:, idx]
        top_features.append(
            {
                "feature": col,
                "anova_f_score": round(float(f_vals[idx]), 2),
                "benign_median": round(float(np.median(col_vals[is_pat_tr == 0])), 4),
                "patator_median": round(float(np.median(col_vals[is_pat_tr == 1])), 4),
                "benign_mean": round(float(np.mean(col_vals[is_pat_tr == 0])), 4),
                "patator_mean": round(float(np.mean(col_vals[is_pat_tr == 1])), 4),
            }
        )
    top30_cols = [feature_cols[i] for i in np.argsort(f_vals)[::-1][:30]]
    del X_tue_tr_imp
    gc.collect()

    # -------------------------------------------------------------------------
    # 4. Evaluate active_model & cand_1_mild_reg (from 200k dedup split) on X_tue_test_raw
    # -------------------------------------------------------------------------
    print("Step 4: Evaluating active_model & cand_1_mild_reg on untouched Tuesday test...", flush=True)
    p_act_tue = active_le.inverse_transform(
        active_bundle["model"].predict(
            active_bundle["scaler"].transform(active_bundle["imputer"].transform(X_tue_test_raw)).astype(np.float32)
        )
    )
    results_on_tue_test: dict[str, Any] = {
        "active_model": eval_tuesday_subset(y_tue_test_str, p_act_tue),
    }

    # Train cand_1_mild_reg on 200k deduplicated split (matching overfitting_study)
    df_200k, _ = load_csv_datasets_stratified(PREPARED_CSV, target_column="Label", max_rows=200000)
    X200 = df_200k[feature_cols].replace([np.inf, -np.inf], np.nan).astype(np.float32)
    y200 = active_le.transform(df_200k["Label"].astype(str).str.strip())
    k200 = ~X200.duplicated(keep="first").to_numpy()
    X200 = X200.loc[k200].reset_index(drop=True)
    y200 = y200[k200]
    X2_tr_f, _, y2_tr_f, _ = train_test_split(X200, y200, test_size=0.20, stratify=y200, random_state=42)
    X2_tr, X2_val, y2_tr, y2_val = train_test_split(X2_tr_f, y2_tr_f, test_size=0.20, stratify=y2_tr_f, random_state=42)
    imp2, scl2 = SimpleImputer(strategy="median"), StandardScaler()
    X2_tr_sc = scl2.fit_transform(imp2.fit_transform(X2_tr)).astype(np.float32)
    X2_val_sc = scl2.transform(imp2.transform(X2_val)).astype(np.float32)
    clf_c1 = XGBClassifier(
        **CAND1_PARAMS, objective="multi:softprob", eval_metric="mlogloss",
        early_stopping_rounds=20, tree_method="hist", n_jobs=4, random_state=42
    )
    clf_c1.fit(X2_tr_sc, y2_tr, eval_set=[(X2_val_sc, y2_val)], verbose=False)
    p_c1_tue = active_le.inverse_transform(
        clf_c1.predict(scl2.transform(imp2.transform(X_tue_test_raw)).astype(np.float32))
    )
    results_on_tue_test["cand_1_mild_reg"] = eval_tuesday_subset(y_tue_test_str, p_c1_tue)
    del df_200k, X200, X2_tr_f, X2_tr, X2_val, X2_tr_sc, X2_val_sc, clf_c1
    gc.collect()

    # -------------------------------------------------------------------------
    # 5. Unseen-Tuesday baseline (Mon+Wed+Thu+Fri only) + Controlled Alternatives
    # -------------------------------------------------------------------------
    print("Step 5: Training Mon+Wed+Thu+Fri baseline & Tuesday-aware alternatives...", flush=True)
    other_days = [
        "Monday-WorkingHours.pcap_ISCX.csv",
        "Wednesday-workingHours.pcap_ISCX.csv",
        "Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv",
        "Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv",
        "Friday-WorkingHours-Morning.pcap_ISCX.csv",
        "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv",
        "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv",
    ]
    df_other, _ = load_csv_datasets_stratified([RAW_CVE_DIR / f for f in other_days], target_column="Label", max_rows=140000)
    y_oth_str = normalize_raw_labels(df_other["Label"]).to_numpy()
    X_oth_raw = df_other[feature_cols].replace([np.inf, -np.inf], np.nan).astype(np.float32)
    del df_other
    gc.collect()

    # 5A: Unseen Tuesday baseline (Mon+Wed+Thu+Fri only -> 0 Patator rows in train)
    le_u = LabelEncoder()
    y_oth_enc = le_u.fit_transform(y_oth_str)
    Xu_tr, Xu_val, yu_tr, yu_val = train_test_split(X_oth_raw, y_oth_enc, test_size=0.20, stratify=y_oth_enc, random_state=42)
    impu, sclu = SimpleImputer(strategy="median"), StandardScaler()
    clf_u = XGBClassifier(
        **CAND1_PARAMS, objective="multi:softprob", eval_metric="mlogloss",
        early_stopping_rounds=20, tree_method="hist", n_jobs=4, random_state=42
    )
    clf_u.fit(
        sclu.fit_transform(impu.fit_transform(Xu_tr)).astype(np.float32),
        yu_tr,
        eval_set=[(sclu.transform(impu.transform(Xu_val)).astype(np.float32), yu_val)],
        verbose=False,
    )
    p_u_tue = le_u.inverse_transform(clf_u.predict(sclu.transform(impu.transform(X_tue_test_raw)).astype(np.float32)))
    results_on_tue_test["unseen_tuesday_no_patator_in_train"] = eval_tuesday_subset(y_tue_test_str, p_u_tue)
    del Xu_tr, Xu_val, clf_u
    gc.collect()

    # 5B: Controlled alternative dataset: Mon+Wed+Thu+Fri + stratified sample of Tuesday_train (70% pool)
    # Take ALL Patator rows from Tuesday_train + 25k BENIGN rows from Tuesday_train
    tue_pat_mask = np.isin(y_tue_tr_str, ["FTP-Patator", "SSH-Patator"])
    tue_ben_idx = np.where(~tue_pat_mask)[0]
    rng = np.random.default_rng(42)
    tue_ben_sample_idx = rng.choice(tue_ben_idx, size=min(25000, len(tue_ben_idx)), replace=False)
    sel_tue_idx = np.concatenate([np.where(tue_pat_mask)[0], tue_ben_sample_idx])

    X_comb_raw = pd.concat([X_oth_raw, X_tue_tr_raw.iloc[sel_tue_idx]], ignore_index=True)
    y_comb_str = np.concatenate([y_oth_str, y_tue_tr_str[sel_tue_idx]])
    valid_c = np.isin(y_comb_str, class_names)
    X_comb_raw = X_comb_raw.loc[valid_c].reset_index(drop=True)
    y_comb_enc = active_le.transform(y_comb_str[valid_c])

    Xc_tr, Xc_val, yc_tr, yc_val = train_test_split(X_comb_raw, y_comb_enc, test_size=0.20, stratify=y_comb_enc, random_state=42)
    impc, sclc = SimpleImputer(strategy="median"), StandardScaler()
    Xc_tr_sc = sclc.fit_transform(impc.fit_transform(Xc_tr)).astype(np.float32)
    Xc_val_sc = sclc.transform(impc.transform(Xc_val)).astype(np.float32)
    Xtue_sc = sclc.transform(impc.transform(X_tue_test_raw)).astype(np.float32)

    # Alt 1: Additional capture-day records (unweighted, cand_1_mild_reg)
    clf_alt1 = XGBClassifier(
        **CAND1_PARAMS, objective="multi:softprob", eval_metric="mlogloss",
        early_stopping_rounds=20, tree_method="hist", n_jobs=4, random_state=42
    )
    clf_alt1.fit(Xc_tr_sc, yc_tr, eval_set=[(Xc_val_sc, yc_val)], verbose=False)
    results_on_tue_test["alt1_plus_tuesday_train_unweighted"] = eval_tuesday_subset(
        y_tue_test_str, active_le.inverse_transform(clf_alt1.predict(Xtue_sc))
    )

    # Alt 2: Mild bounded class weighting (cap=3.0) on same split
    cnts = np.bincount(yc_tr, minlength=len(class_names))
    sw_mild = np.minimum(3.0, np.sqrt(np.max(cnts) / np.maximum(cnts, 1)))[yc_tr]
    clf_alt2 = XGBClassifier(
        **CAND1_PARAMS, objective="multi:softprob", eval_metric="mlogloss",
        early_stopping_rounds=20, tree_method="hist", n_jobs=4, random_state=42
    )
    clf_alt2.fit(Xc_tr_sc, yc_tr, sample_weight=sw_mild, eval_set=[(Xc_val_sc, yc_val)], verbose=False)
    results_on_tue_test["alt2_plus_tuesday_train_mild_weight_cap3"] = eval_tuesday_subset(
        y_tue_test_str, active_le.inverse_transform(clf_alt2.predict(Xtue_sc))
    )

    # Alt 3: Top-30 distinguishing features selected from training data only
    top30_idx = [feature_cols.index(c) for c in top30_cols]
    clf_alt3 = XGBClassifier(
        **CAND1_PARAMS, objective="multi:softprob", eval_metric="mlogloss",
        early_stopping_rounds=20, tree_method="hist", n_jobs=4, random_state=42
    )
    clf_alt3.fit(Xc_tr_sc[:, top30_idx], yc_tr, eval_set=[(Xc_val_sc[:, top30_idx], yc_val)], verbose=False)
    results_on_tue_test["alt3_plus_tuesday_train_top30_features"] = eval_tuesday_subset(
        y_tue_test_str, active_le.inverse_transform(clf_alt3.predict(Xtue_sc[:, top30_idx]))
    )

    out = {
        "elapsed_s": round(time.perf_counter() - t0, 2),
        "tuesday_audit": tuesday_audit,
        "top15_distinguishing_features_train_only": top_features,
        "top30_selected_features": top30_cols,
        "untouched_tuesday_test_comparison": results_on_tue_test,
    }
    out_path = OUT_DIR / "patator_investigation_results.json"
    out_path.write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(f"Wrote {out_path}", flush=True)


if __name__ == "__main__":
    main()
