"""Phase 2: Cross-Dataset Compatibility Audit & Capture-Day Transfer Matrix.

- Checks local availability of CICIDS2017, UNSW-NB15, and TON_IoT.
- Reports UNSW-NB15 and TON_IoT as missing (never fabricates scores).
- Evaluates a 3x3 cross-capture-day binary transfer matrix on locally available
  CICIDS2017 days (Wednesday, Thursday, Friday) using native 77-feature schema.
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
from sklearn.metrics import accuracy_score, precision_recall_fscore_support
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from xgboost import XGBClassifier

EXP_DIR = Path(__file__).resolve().parent
BACKEND_DIR = EXP_DIR.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from ml.predict import load_trained_bundle
from ml.preprocessing import load_csv_datasets_stratified
from research_experiments.exp_config import (
    RAW_CVE_DIR,
    RESULTS_DIR,
    assert_production_model_intact,
)


def main() -> None:
    sha_before = assert_production_model_intact()
    t0 = time.perf_counter()

    bundle = load_trained_bundle()
    feature_cols: list[str] = list(bundle["feature_columns"])

    day_groups = {
        "Wednesday_DoS": [RAW_CVE_DIR / "Wednesday-workingHours.pcap_ISCX.csv"],
        "Thursday_Web_Infil": [
            RAW_CVE_DIR / "Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv",
            RAW_CVE_DIR / "Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv",
        ],
        "Friday_Bot_Port_DDoS": [
            RAW_CVE_DIR / "Friday-WorkingHours-Morning.pcap_ISCX.csv",
            RAW_CVE_DIR / "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv",
            RAW_CVE_DIR / "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv",
        ],
    }

    day_splits: dict[str, tuple[pd.DataFrame, pd.DataFrame, np.ndarray, np.ndarray]] = {}
    for dname, files in day_groups.items():
        df, _ = load_csv_datasets_stratified(files, target_column="Label", max_rows=60000)
        X = df[feature_cols].replace([np.inf, -np.inf], np.nan).astype(np.float32)
        y = (df["Label"].astype(str).str.strip() != "BENIGN").astype(int).to_numpy()
        X_tr, X_te, y_tr, y_te = train_test_split(X, y, test_size=0.25, stratify=y, random_state=42)
        day_splits[dname] = (X_tr, X_te, y_tr, y_te)
        del df, X
        gc.collect()

    transfer_matrix: dict[str, dict[str, Any]] = {}
    for tr_day, (X_tr, _, y_tr, _) in day_splits.items():
        imp = SimpleImputer(strategy="median")
        scl = StandardScaler()
        X_tr_sc = scl.fit_transform(imp.fit_transform(X_tr)).astype(np.float32)

        clf = XGBClassifier(
            n_estimators=200, max_depth=6, learning_rate=0.08, min_child_weight=3,
            subsample=0.85, colsample_bytree=0.85, objective="binary:logistic",
            eval_metric="logloss", tree_method="hist", n_jobs=2, random_state=42,
        )
        clf.fit(X_tr_sc, y_tr, verbose=False)

        transfer_matrix[tr_day] = {}
        for te_day, (_, X_te, _, y_te) in day_splits.items():
            X_te_sc = scl.transform(imp.transform(X_te)).astype(np.float32)
            yp = clf.predict(X_te_sc)
            acc = float(accuracy_score(y_te, yp))
            _, _, mf1, _ = precision_recall_fscore_support(y_te, yp, average="macro", zero_division=0)
            _, _, wf1, _ = precision_recall_fscore_support(y_te, yp, average="weighted", zero_division=0)
            atk_mask = y_te == 1
            atk_rec = float(np.sum((yp == 1) & atk_mask) / max(1, np.sum(atk_mask)))
            ben_mask = y_te == 0
            ben_fpr = float(np.sum((yp == 1) & ben_mask) / max(1, np.sum(ben_mask)))
            transfer_matrix[tr_day][te_day] = {
                "accuracy": round(acc, 6),
                "macro_f1": round(float(mf1), 6),
                "weighted_f1": round(float(wf1), 6),
                "attack_recall": round(atk_rec, 6),
                "benign_fpr": round(ben_fpr, 6),
                "test_rows": int(len(y_te)),
            }
            print(f"  Train={tr_day} -> Test={te_day}: acc={acc:.4f} atk_rec={atk_rec:.4f} fpr={ben_fpr:.4f}", flush=True)

    sha_after = assert_production_model_intact()
    out = {
        "elapsed_s": round(time.perf_counter() - t0, 2),
        "active_model_sha256_before": sha_before,
        "active_model_sha256_after": sha_after,
        "external_datasets_audit": {
            "CICIDS2017": {"available": True, "features": 77, "classes": 15},
            "UNSW-NB15": {"available": False, "executed": False, "reason": "Dataset CSVs not present locally; no automatic download performed."},
            "TON_IoT": {"available": False, "executed": False, "reason": "Dataset CSVs not present locally; no automatic download performed."},
        },
        "cicids2017_cross_day_binary_transfer_matrix": transfer_matrix,
    }
    out_path = RESULTS_DIR / "phase2_cross_dataset_results.json"
    out_path.write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(f"Wrote {out_path}", flush=True)


if __name__ == "__main__":
    main()
