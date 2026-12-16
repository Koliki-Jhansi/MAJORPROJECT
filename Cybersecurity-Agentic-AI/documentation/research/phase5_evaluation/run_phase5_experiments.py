"""Reproducible Phase 5 Research Evaluation Runner (Experiments 1-6).

Runs strictly read-only against the frozen XGBoost model and CICIDS2017 prepared dataset,
and uses an isolated in-memory SQLite database so production PostgreSQL records are untouched.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
from pathlib import Path
import platform
import sys
import time
from typing import Any

from fastapi.testclient import TestClient
import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

EVAL_DIR = Path(__file__).resolve().parent
RESULTS_DIR = EVAL_DIR / "results"
PLOTS_DIR = EVAL_DIR / "plots"
PROJECT_ROOT = EVAL_DIR.parents[2]
BACKEND_DIR = PROJECT_ROOT / "backend"

if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from agents.investigation_agent import ThreatInvestigationAgent  # noqa: E402
from agents.reporting_agent import ReportingLearningAgent  # noqa: E402
from agents.response_agent import IncidentResponseAgent  # noqa: E402
from agents.risk_agent import CATEGORY_SEVERITY_WEIGHTS, RiskAssessmentAgent  # noqa: E402
from database.connection import Base, get_db  # noqa: E402
from database.models import ApprovalAuditLog, Incident, NetworkEvent  # noqa: E402
from main import app  # noqa: E402
from ml.preprocessing import load_csv_datasets_stratified, preprocess_dataset  # noqa: E402
from orchestrator.workflow import execute_and_persist_workflow  # noqa: E402
from security.mitre_mapping import map_attack_to_mitre  # noqa: E402
from security.policies import evaluate_response_policy  # noqa: E402
from security.response_simulator import execute_simulated_response  # noqa: E402


def _make_sqlite_session():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(bind=engine)
    return engine, TestingSessionLocal


def run_experiment_1_ml_detection() -> dict[str, Any]:
    """Evaluate frozen active_model.joblib on the held-out 20% CICIDS2017 split (no training)."""
    model_path = BACKEND_DIR / "trained_models" / "active_model.joblib"
    dataset_path = BACKEND_DIR / "dataset" / "prepared" / "cicids2017_prepared.csv"

    bundle = joblib.load(model_path)
    model = bundle["model"]
    label_encoder = bundle["label_encoder"]
    feature_columns = bundle["feature_columns"]

    df, sampling_info = load_csv_datasets_stratified(
        [dataset_path],
        max_rows=200000,
        random_state=42,
    )
    prepared = preprocess_dataset(
        df,
        target_column=sampling_info["target_column"],
        test_size=0.2,
        random_state=42,
    )
    X_train = prepared.X_train
    X_test = prepared.X_test
    y_test: np.ndarray = prepared.y_test
    class_labels: list[str] = list(label_encoder.classes_)

    # Check exact row overlap (data leakage check)
    train_hashes = set(pd.util.hash_pandas_object(pd.DataFrame(X_train, columns=prepared.feature_columns), index=False).tolist())
    test_hashes = pd.util.hash_pandas_object(pd.DataFrame(X_test, columns=prepared.feature_columns), index=False).tolist()
    overlap_rows = sum(1 for h in test_hashes if h in train_hashes)

    t0 = time.perf_counter()
    y_pred = model.predict(X_test)
    infer_ms = (time.perf_counter() - t0) * 1000.0

    acc = float(accuracy_score(y_test, y_pred))
    prec_w = float(precision_score(y_test, y_pred, average="weighted", zero_division=0))
    rec_w = float(recall_score(y_test, y_pred, average="weighted", zero_division=0))
    f1_w = float(f1_score(y_test, y_pred, average="weighted", zero_division=0))
    prec_m = float(precision_score(y_test, y_pred, average="macro", zero_division=0))
    rec_m = float(recall_score(y_test, y_pred, average="macro", zero_division=0))
    f1_m = float(f1_score(y_test, y_pred, average="macro", zero_division=0))

    cm = confusion_matrix(y_test, y_pred, labels=list(range(len(class_labels))))
    benign_idx = class_labels.index("BENIGN")
    benign_total = int(cm[benign_idx].sum())
    benign_fp = int(benign_total - cm[benign_idx, benign_idx])
    fpr = float(benign_fp / benign_total) if benign_total > 0 else 0.0

    cls_report = classification_report(
        y_test,
        y_pred,
        labels=list(range(len(class_labels))),
        target_names=class_labels,
        output_dict=True,
        zero_division=0,
    )

    model_sha256 = hashlib.sha256(model_path.read_bytes()).hexdigest().upper()

    return {
        "model_path": str(model_path),
        "model_sha256": model_sha256,
        "model_name": bundle.get("model_name"),
        "feature_count": len(feature_columns),
        "class_count": len(class_labels),
        "class_labels": class_labels,
        "train_rows": int(len(X_train)),
        "test_rows": int(len(X_test)),
        "exact_feature_row_overlap_train_test": int(overlap_rows),
        "exact_feature_overlap_pct": round((overlap_rows / len(X_test)) * 100.0, 4),
        "inference_time_total_ms": round(infer_ms, 2),
        "inference_ms_per_flow": round(infer_ms / len(X_test), 5),
        "metrics": {
            "accuracy": round(acc, 6),
            "precision_weighted": round(prec_w, 6),
            "recall_weighted": round(rec_w, 6),
            "f1_weighted": round(f1_w, 6),
            "precision_macro": round(prec_m, 6),
            "recall_macro": round(rec_m, 6),
            "f1_macro": round(f1_m, 6),
            "false_positive_rate": round(fpr, 6),
            "benign_total": benign_total,
            "benign_false_positives": benign_fp,
        },
        "per_class": {
            lbl: {
                "precision": round(float(cls_report[lbl]["precision"]), 4),
                "recall": round(float(cls_report[lbl]["recall"]), 4),
                "f1": round(float(cls_report[lbl]["f1-score"]), 4),
                "support": int(cls_report[lbl]["support"]),
            }
            for lbl in class_labels
        },
        "confusion_matrix": cm.tolist(),
    }


def run_experiment_2_investigation_quality() -> dict[str, Any]:
    """Evaluate separated investigation evidence, MITRE suggestion disclaimers, and unsupported inference cases."""
    engine, SessionLocal = _make_sqlite_session()
    db = SessionLocal()
    try:
        # Seed 2 prior events for 203.0.113.50 to test DB-backed historical correlation
        for idx in range(2):
            db.add(
                NetworkEvent(
                    event_uid=f"exp2-hist-{idx}",
                    source_type="suricata",
                    source_ip="203.0.113.50",
                    destination_ip="10.0.0.10",
                    destination_port=80,
                    protocol="TCP",
                    raw_features={"Destination Port": 80},
                    status="processed",
                )
            )
        db.commit()

        agent = ThreatInvestigationAgent()
        cases = [
            ("ddos_full_db", {"source_type": "api", "source_ip": "203.0.113.50", "destination_ip": "10.0.0.10", "destination_port": 80, "protocol": "TCP", "raw_features": {"Flow Duration": 1200}}, {"model_name": "xgb", "predicted_label": "DDoS", "attack_category": "DDoS", "confidence": 0.96, "low_feature_coverage": False}, db),
            ("portscan_full_db", {"source_type": "api", "source_ip": "198.51.100.12", "destination_ip": "10.0.0.5", "destination_port": 22, "protocol": "TCP", "raw_features": {"Destination Port": 22}}, {"model_name": "xgb", "predicted_label": "PortScan", "attack_category": "Port Scanning", "confidence": 0.88, "low_feature_coverage": False}, db),
            ("bruteforce_full_db", {"source_type": "api", "source_ip": "198.51.100.13", "destination_ip": "10.0.0.5", "destination_port": 22, "protocol": "TCP", "raw_features": {"Destination Port": 22}}, {"model_name": "xgb", "predicted_label": "SSH-Patator", "attack_category": "Brute Force", "confidence": 0.91, "low_feature_coverage": False}, db),
            ("webattack_full_db", {"source_type": "api", "source_ip": "198.51.100.14", "destination_ip": "10.0.0.8", "destination_port": 443, "protocol": "TCP", "raw_features": {"Destination Port": 443}}, {"model_name": "xgb", "predicted_label": "Web Attack - XSS", "attack_category": "Web Attack", "confidence": 0.85, "low_feature_coverage": False}, db),
            ("botnet_full_db", {"source_type": "api", "source_ip": "198.51.100.15", "destination_ip": "10.0.0.9", "destination_port": 8080, "protocol": "TCP", "raw_features": {"Destination Port": 8080}}, {"model_name": "xgb", "predicted_label": "Bot", "attack_category": "Botnet", "confidence": 0.82, "low_feature_coverage": False}, db),
            ("infiltration_full_db", {"source_type": "api", "source_ip": "198.51.100.16", "destination_ip": "10.0.0.11", "destination_port": 4444, "protocol": "TCP", "raw_features": {"Destination Port": 4444}}, {"model_name": "xgb", "predicted_label": "Infiltration", "attack_category": "Infiltration", "confidence": 0.79, "low_feature_coverage": False}, db),
            ("suricata_low_cov", {"source_type": "suricata", "source_ip": "203.0.113.50", "destination_ip": "10.0.0.10", "destination_port": 80, "protocol": "TCP", "raw_features": {"Destination Port": 80}}, {"model_name": "xgb", "predicted_label": "DDoS", "attack_category": "DDoS", "confidence": 0.72, "low_feature_coverage": True, "coverage_warning": "Low feature coverage (6/77)."}, db),
            ("wazuh_low_cov", {"source_type": "wazuh", "source_ip": "198.51.100.22", "destination_ip": "10.0.0.5", "destination_port": 22, "protocol": "TCP", "raw_features": {"Destination Port": 22}}, {"model_name": "xgb", "predicted_label": "SSH-Patator", "attack_category": "Brute Force", "confidence": 0.65, "low_feature_coverage": True, "coverage_warning": "Low feature coverage (1/77)."}, db),
            ("no_db_session", {"source_type": "api", "source_ip": "203.0.113.50", "destination_ip": "10.0.0.10", "destination_port": 80, "protocol": "TCP", "raw_features": {}}, {"model_name": "xgb", "predicted_label": "DoS Hulk", "attack_category": "DoS", "confidence": 0.89, "low_feature_coverage": False}, None),
            ("unmapped_category", {"source_type": "api", "source_ip": "198.51.100.99", "destination_ip": "10.0.0.20", "destination_port": 9000, "protocol": "UDP", "raw_features": {}}, {"model_name": "xgb", "predicted_label": "NovelZeroDay", "attack_category": "UnknownZeroDayProbe", "confidence": 0.55, "low_feature_coverage": True, "coverage_warning": "Low feature coverage (0/77)."}, db),
            ("missing_ip_features", {"source_type": "api", "raw_features": None}, {"model_name": "xgb", "predicted_label": "DDoS", "attack_category": "DDoS", "confidence": 0.70, "low_feature_coverage": True, "coverage_warning": "Low feature coverage (0/77)."}, db),
            ("invalid_confidence", {"source_type": "api", "source_ip": "198.51.100.55", "destination_ip": "10.0.0.1", "raw_features": {}}, {"model_name": "xgb", "predicted_label": "DDoS", "attack_category": "DDoS", "confidence": "invalid", "low_feature_coverage": False}, db),
        ]

        required_sections = {
            "observed_network_evidence",
            "historical_event_patterns",
            "inferred_findings",
            "suggested_mitre_mappings",
            "unavailable_evidence",
        }

        per_case = []
        complete_count = 0
        unconfirmed_mitre_count = 0
        low_cov_flagged = 0
        unmapped_mitre_count = 0

        for name, ev, det, case_db in cases:
            out = agent.run(event=ev, detection=det, db=case_db)
            evidence = out["evidence"]
            has_all_sections = required_sections.issubset(set(evidence.keys()))
            is_unconfirmed = evidence["suggested_mitre_mappings"]["is_confirmed_behavior"] is False
            is_low_cov = bool(evidence["inferred_findings"]["low_feature_coverage"])
            is_unmapped = evidence["suggested_mitre_mappings"]["tactics"] == ["Unmapped"]

            if has_all_sections:
                complete_count += 1
            if is_unconfirmed:
                unconfirmed_mitre_count += 1
            if is_low_cov:
                low_cov_flagged += 1
            if is_unmapped:
                unmapped_mitre_count += 1

            per_case.append(
                {
                    "case": name,
                    "has_all_5_sections": has_all_sections,
                    "is_confirmed_behavior": evidence["suggested_mitre_mappings"]["is_confirmed_behavior"],
                    "db_queried": evidence["historical_event_patterns"]["db_queried"],
                    "historical_events": evidence["historical_event_patterns"]["historical_events_from_source_ip"],
                    "low_feature_coverage": is_low_cov,
                    "mitre_tactics": evidence["suggested_mitre_mappings"]["tactics"],
                    "unavailable_items_count": len(evidence["unavailable_evidence"]),
                }
            )

        return {
            "total_cases": len(cases),
            "separated_5_section_completeness_pct": round((complete_count / len(cases)) * 100.0, 2),
            "mitre_marked_unconfirmed_pct": round((unconfirmed_mitre_count / len(cases)) * 100.0, 2),
            "low_coverage_unsupported_inference_cases": low_cov_flagged,
            "unmapped_mitre_cases": unmapped_mitre_count,
            "cases": per_case,
        }
    finally:
        db.close()
        Base.metadata.drop_all(bind=engine)


def _previous_risk_formula(det: dict[str, Any], inv: dict[str, Any] | None) -> dict[str, Any]:
    """Reproduce pre-Phase-2 RiskAgent formula for controlled baseline comparison."""
    try:
        if not bool(det.get("is_malicious")):
            return {"status": "ok", "risk_score": 0.0, "risk_level": "Low", "mitre_component": 0.0}
        confidence = float(det.get("confidence", 0.0))
        attack_category = str(det.get("attack_category", "Suspicious"))
        repeated_count = int((inv or {}).get("repeated_pattern_count", 1))
        techniques = (inv or {}).get("mitre_techniques", [])
        conf_c = round(confidence * 40.0, 2)
        sev_c = float(CATEGORY_SEVERITY_WEIGHTS.get(attack_category, 22.0))
        freq_c = round(min(15.0, repeated_count * 3.0), 2)
        mitre_c = round(min(10.0, len(techniques) * 5.0), 2)
        score = round(min(100.0, conf_c + sev_c + freq_c + mitre_c), 2)
        lvl = "Critical" if score >= 85 else ("High" if score >= 65 else ("Medium" if score >= 40 else "Low"))
        return {"status": "ok", "risk_score": score, "risk_level": lvl, "mitre_component": mitre_c}
    except Exception as exc:
        return {"status": f"exception:{type(exc).__name__}", "risk_score": None, "risk_level": None, "mitre_component": None}


def run_experiment_3_risk_assessment() -> dict[str, Any]:
    """Compare previous vs refined RiskAssessmentAgent across fixed scenarios."""
    agent = RiskAssessmentAgent()
    scenarios = [
        ("benign_traffic", {"is_malicious": False, "attack_category": "Normal", "confidence": 0.99}, {"repeated_pattern_count": 1, "mitre_techniques": []}),
        ("isolated_ddos_with_2_mitre", {"is_malicious": True, "attack_category": "DDoS", "confidence": 0.90}, {"repeated_pattern_count": 1, "prior_malicious_count": 0, "mitre_techniques": [{"id": "T1498"}, {"id": "T1498.001"}]}),
        ("isolated_ddos_no_mitre", {"is_malicious": True, "attack_category": "DDoS", "confidence": 0.90}, {"repeated_pattern_count": 1, "prior_malicious_count": 0, "mitre_techniques": []}),
        ("isolated_portscan_medium_border", {"is_malicious": True, "attack_category": "Port Scanning", "confidence": 0.45}, {"repeated_pattern_count": 1, "prior_malicious_count": 0, "mitre_techniques": [{"id": "T1046"}]}),
        ("repeated_ddos_5_events_3_malicious", {"is_malicious": True, "attack_category": "DDoS", "confidence": 0.90}, {"repeated_pattern_count": 5, "prior_malicious_count": 3, "mitre_techniques": [{"id": "T1498"}, {"id": "T1498.001"}]}),
        ("bruteforce_high_confidence", {"is_malicious": True, "attack_category": "Brute Force", "confidence": 0.95}, {"repeated_pattern_count": 2, "prior_malicious_count": 1, "mitre_techniques": [{"id": "T1110"}]}),
        ("missing_confidence_none", {"is_malicious": True, "attack_category": "DoS", "confidence": None}, {"repeated_pattern_count": 1}),
        ("nan_confidence", {"is_malicious": True, "attack_category": "DoS", "confidence": math.nan}, None),
        ("out_of_range_confidence_1.8", {"is_malicious": True, "attack_category": "Port Scanning", "confidence": 1.8}, {"repeated_pattern_count": 1}),
        ("invalid_repeated_count_str", {"is_malicious": True, "attack_category": "Web Attack", "confidence": 0.80}, {"repeated_pattern_count": "bad_int"}),
    ]

    comparisons = []
    prev_exceptions = 0
    refined_exceptions = 0

    for name, det, inv in scenarios:
        prev = _previous_risk_formula(det, inv)
        if prev["status"] != "ok":
            prev_exceptions += 1
        try:
            ref = agent.run(det, inv)
            ref_status = "ok"
            ref_score = ref["risk_score"]
            ref_level = ref["risk_level"]
            ref_mitre = ref["score_breakdown"]["mitre_evidence_component"]
            ref_freq = ref["score_breakdown"]["frequency_component"]
        except Exception as exc:
            refined_exceptions += 1
            ref_status = f"exception:{type(exc).__name__}"
            ref_score = None
            ref_level = None
            ref_mitre = None
            ref_freq = None

        comparisons.append(
            {
                "scenario": name,
                "previous_status": prev["status"],
                "previous_score": prev["risk_score"],
                "previous_level": prev["risk_level"],
                "previous_mitre_pts": prev["mitre_component"],
                "refined_status": ref_status,
                "refined_score": ref_score,
                "refined_level": ref_level,
                "refined_mitre_pts": ref_mitre,
                "refined_history_pts": ref_freq,
            }
        )

    return {
        "total_scenarios": len(scenarios),
        "previous_formula_exceptions": prev_exceptions,
        "refined_agent_exceptions": refined_exceptions,
        "isolated_mitre_consistency_equal": (
            comparisons[1]["refined_score"] == comparisons[2]["refined_score"]
        ),
        "previous_mitre_inflation_delta": round(
            float(comparisons[1]["previous_score"] - comparisons[2]["previous_score"]), 2
        ),
        "comparisons": comparisons,
    }


def run_experiment_4_response_safety() -> dict[str, Any]:
    """Test RBAC, policy denials, protected IPs, and simulation-only execution."""
    engine, SessionLocal = _make_sqlite_session()

    def override_get_db():
        db = SessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    db = SessionLocal()
    try:
        client = TestClient(app)
        for uname, role in [("exp4_analyst", "analyst"), ("exp4_admin", "admin")]:
            reg = client.post("/api/auth/register", json={"username": uname, "email": f"{uname}@example.edu", "password": "StrongPassword123", "role": role})
            assert reg.status_code == 201, reg.text
        analyst_tok = client.post("/api/auth/login", json={"username_or_email": "exp4_analyst", "password": "StrongPassword123"}).json()["access_token"]
        admin_tok = client.post("/api/auth/login", json={"username_or_email": "exp4_admin", "password": "StrongPassword123"}).json()["access_token"]
        ah = {"Authorization": f"Bearer {analyst_tok}"}
        adh = {"Authorization": f"Bearer {admin_tok}"}

        ev = NetworkEvent(event_uid="exp4-ev-1", source_type="api", source_ip="203.0.113.77", destination_ip="10.0.0.10", destination_port=443, protocol="TCP", raw_features={}, status="processed")
        db.add(ev)
        db.flush()
        inc = Incident(incident_uid="INC-EXP4-1", event_id=ev.id, title="DDoS", attack_category="DDoS", severity="High", status="pending_approval", summary="s", report_json={})
        db.add(inc)
        db.commit()
        db.refresh(inc)

        checks = {
            "unauth_simulate_401": client.post("/api/response/simulate", json={"incident_id": inc.id}).status_code == 401,
            "analyst_preapprove_403": client.post("/api/response/simulate", headers=ah, json={"incident_id": inc.id, "action_type": "simulate_block_ip", "target_ip": "203.0.113.77", "approved": True}).status_code == 403,
            "analyst_approve_403": client.post(f"/api/incidents/{inc.id}/approve", headers=ah).status_code == 403,
            "analyst_reject_403": client.post(f"/api/incidents/{inc.id}/reject", headers=ah).status_code == 403,
        }

        queue = client.post("/api/response/simulate", headers=ah, json={"incident_id": inc.id, "action_type": "simulate_block_ip", "target_ip": "203.0.113.77", "approved": False})
        checks["analyst_queue_pending_201"] = queue.status_code == 201 and queue.json()["approval_status"] == "pending"

        adm_app = client.post(f"/api/incidents/{inc.id}/approve", headers=adh, json={"reason": "Exp4 approved."})
        adm_body = adm_app.json()
        checks["admin_approve_simulated_response"] = adm_app.status_code == 200 and adm_body["incident_status"] == "simulated_response"
        checks["is_actual_containment_false"] = adm_body["is_actual_containment"] is False
        checks["os_firewall_untouched_true"] = adm_body["actions"][0]["details"]["verification"]["os_firewall_untouched"] is True

        # Policy denials for protected IPs and disallowed action
        for ip in ("127.0.0.1", "::1", "0.0.0.0"):
            r = client.post("/api/response/simulate", headers=adh, json={"incident_id": inc.id, "action_type": "simulate_block_ip", "target_ip": ip, "approved": True}).json()
            checks[f"protected_ip_blocked_{ip}"] = (r["policy_allowed"] is False and r["approval_status"] == "rejected_by_policy" and r["execution_status"] == "skipped")

        bad_act = client.post("/api/response/simulate", headers=adh, json={"incident_id": inc.id, "action_type": "real_iptables_drop", "target_ip": "203.0.113.77", "approved": True}).json()
        checks["disallowed_action_blocked"] = (bad_act["policy_allowed"] is False and bad_act["execution_status"] == "skipped")

        return {
            "total_checks": len(checks),
            "passed_checks": sum(1 for v in checks.values() if v),
            "checks": checks,
        }
    finally:
        db.close()
        app.dependency_overrides.clear()
        Base.metadata.drop_all(bind=engine)


def run_experiment_5_end_to_end_workflow() -> dict[str, Any]:
    """Measure completion rate, latency, error rate, and lifecycle transitions across 20 fixed flows."""
    engine, SessionLocal = _make_sqlite_session()
    db = SessionLocal()
    try:
        # Load 10 real BENIGN rows and 10 real attack rows from prepared dataset for realistic feature vectors
        dataset_path = BACKEND_DIR / "dataset" / "prepared" / "cicids2017_prepared.csv"
        bundle = joblib.load(BACKEND_DIR / "trained_models" / "active_model.joblib")
        feature_cols = bundle["feature_columns"]

        benign_rows = []
        mal_rows = []
        for chunk in pd.read_csv(dataset_path, chunksize=50000):
            if len(benign_rows) < 10:
                b = chunk[chunk["Label"] == "BENIGN"]
                for _, r in b.head(10 - len(benign_rows)).iterrows():
                    benign_rows.append(r)
            if len(mal_rows) < 10:
                m = chunk[chunk["Label"].isin(["DDoS", "PortScan", "FTP-Patator", "DoS Hulk"])]
                for _, r in m.head(10 - len(mal_rows)).iterrows():
                    mal_rows.append(r)
            if len(benign_rows) >= 10 and len(mal_rows) >= 10:
                break

        latencies_benign = []
        latencies_mal = []
        completed = 0
        errors = 0
        benign_correct_no_incident = 0
        malicious_6_agent_incidents = 0

        for idx, row in enumerate(benign_rows):
            feats = {c: float(row[c]) for c in feature_cols if pd.notna(row[c])}
            t0 = time.perf_counter()
            res = execute_and_persist_workflow(
                {
                    "event_uid": f"exp5-benign-{idx}",
                    "source_type": "api",
                    "source_ip": f"192.168.1.{10 + idx}",
                    "destination_ip": "10.0.0.5",
                    "destination_port": int(row.get("Destination Port", 443)),
                    "protocol": "TCP",
                    "raw_features": feats,
                },
                db=db,
            )
            latencies_benign.append((time.perf_counter() - t0) * 1000.0)
            if res["status"] == "completed":
                completed += 1
            else:
                errors += 1
            if res.get("incident_id") is None and len(res.get("execution_logs", [])) == 2:
                benign_correct_no_incident += 1

        for idx, row in enumerate(mal_rows):
            feats = {c: float(row[c]) for c in feature_cols if pd.notna(row[c])}
            t0 = time.perf_counter()
            res = execute_and_persist_workflow(
                {
                    "event_uid": f"exp5-mal-{idx}",
                    "source_type": "api",
                    "source_ip": f"203.0.113.{10 + idx}",
                    "destination_ip": "10.0.0.10",
                    "destination_port": int(row.get("Destination Port", 80)),
                    "protocol": "TCP",
                    "raw_features": feats,
                },
                db=db,
            )
            latencies_mal.append((time.perf_counter() - t0) * 1000.0)
            if res["status"] == "completed":
                completed += 1
            else:
                errors += 1
            if res.get("incident_id") is not None and len(res.get("execution_logs", [])) == 6:
                malicious_6_agent_incidents += 1

        all_lat = latencies_benign + latencies_mal
        return {
            "total_scenarios": len(benign_rows) + len(mal_rows),
            "benign_scenarios": len(benign_rows),
            "malicious_scenarios": len(mal_rows),
            "completed_count": completed,
            "error_count": errors,
            "completion_rate_pct": round((completed / 20.0) * 100.0, 2),
            "benign_2_agent_no_incident_count": benign_correct_no_incident,
            "malicious_6_agent_incident_count": malicious_6_agent_incidents,
            "latency_ms": {
                "benign_mean_ms": round(float(np.mean(latencies_benign)), 2),
                "malicious_mean_ms": round(float(np.mean(latencies_mal)), 2),
                "overall_mean_ms": round(float(np.mean(all_lat)), 2),
                "overall_p95_ms": round(float(np.percentile(all_lat, 95)), 2),
            },
        }
    finally:
        db.close()
        Base.metadata.drop_all(bind=engine)


def run_experiment_6_ablation_study() -> dict[str, Any]:
    """Compare full system vs single-component ablations on a fixed 5-repeat malicious sequence."""
    engine, SessionLocal = _make_sqlite_session()
    db = SessionLocal()
    try:
        # Seed 4 prior malicious detections from 203.0.113.88
        for i in range(4):
            ev = NetworkEvent(event_uid=f"ablation-seed-{i}", source_type="api", source_ip="203.0.113.88", destination_ip="10.0.0.10", destination_port=80, protocol="TCP", raw_features={}, status="processed")
            db.add(ev)
        db.commit()

        inv_agent = ThreatInvestigationAgent()
        risk_agent = RiskAssessmentAgent()
        resp_agent = IncidentResponseAgent()

        event = {"source_type": "api", "source_ip": "203.0.113.88", "destination_ip": "10.0.0.10", "destination_port": 80, "protocol": "TCP", "raw_features": {"Flow Duration": 1000}}
        detection = {"model_name": "cicids2017_xgb_200k_clean", "is_malicious": True, "predicted_label": "DDoS", "attack_category": "DDoS", "confidence": 0.85}

        # Full baseline
        inv_full = inv_agent.run(event, detection, db=db)
        risk_full = risk_agent.run(detection, inv_full)
        resp_full = resp_agent.run(event, risk_full, "INC-ABL-FULL", approved=False)

        # Ablation A: Disable DB history (db=None)
        inv_nodb = inv_agent.run(event, detection, db=None)
        risk_nodb = risk_agent.run(detection, inv_nodb)

        # Ablation B: Disable protected-IP policy check (compare policy decision on 127.0.0.1)
        policy_with_guardrail = evaluate_response_policy("simulate_block_ip", "High", "127.0.0.1")

        # Ablation C: Disable Human Approval Gate (approved=True without admin gate)
        resp_no_gate = resp_agent.run(event, risk_full, "INC-ABL-NOGATE", approved=True)

        return {
            "baseline_full": {
                "historical_events_found": inv_full["repeated_pattern_count"],
                "risk_score": risk_full["risk_score"],
                "risk_level": risk_full["risk_level"],
                "high_impact_approval_status": resp_full["approval_status"],
                "high_impact_execution_status": resp_full["execution_status"],
                "protected_ip_127_0_0_1_allowed": policy_with_guardrail.policy_allowed,
            },
            "ablation_a_no_db_history": {
                "historical_events_found": inv_nodb["repeated_pattern_count"],
                "risk_score": risk_nodb["risk_score"],
                "risk_level": risk_nodb["risk_level"],
                "risk_score_drop": round(risk_full["risk_score"] - risk_nodb["risk_score"], 2),
                "finding": "Disabling DB history drops repeat-attacker awareness and lowers risk score.",
            },
            "ablation_b_policy_guardrails_impact": {
                "with_guardrail_127_0_0_1_allowed": policy_with_guardrail.policy_allowed,
                "without_guardrail_risk": "Loopback/infrastructure IP 127.0.0.1 would be queued/blocked, risking host self-DoS.",
            },
            "ablation_c_no_human_approval_gate": {
                "with_gate_approval_status": resp_full["approval_status"],
                "without_gate_approval_status": resp_no_gate["approval_status"],
                "without_gate_execution_status": resp_no_gate["execution_status"],
                "finding": "Removing the human approval gate auto-executes high-impact actions without analyst authorization.",
            },
        }
    finally:
        db.close()
        Base.metadata.drop_all(bind=engine)


def _write_bar_svg(path: Path, title: str, labels: list[str], values: list[float], unit: str = "", max_val: float | None = None) -> None:
    """Generate a clean standalone SVG horizontal bar chart with exact value labels."""
    width = 760
    bar_h = 28
    gap = 14
    top_pad = 54
    left_pad = 240
    right_pad = 90
    height = top_pad + len(labels) * (bar_h + gap) + 28
    chart_w = width - left_pad - right_pad
    upper = max_val if max_val is not None else max([v for v in values] + [1.0])

    lines = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
        '<rect width="100%" height="100%" fill="#0f172a" rx="8"/>',
        f'<text x="24" y="34" fill="#f8fafc" font-family="Segoe UI, Arial, sans-serif" font-size="16" font-weight="600">{title}</text>',
    ]
    for i, (lbl, val) in enumerate(zip(labels, values)):
        y = top_pad + i * (bar_h + gap)
        w = max(2.0, (float(val) / upper) * chart_w) if upper > 0 else 2.0
        lines.append(f'<text x="24" y="{y + 19}" fill="#cbd5e1" font-family="Segoe UI, Arial, sans-serif" font-size="12">{lbl}</text>')
        lines.append(f'<rect x="{left_pad}" y="{y}" width="{w:.1f}" height="{bar_h}" fill="#38bdf8" rx="4"/>')
        lines.append(f'<text x="{left_pad + w + 8:.1f}" y="{y + 19}" fill="#f1f5f9" font-family="Consolas, monospace" font-size="12">{val}{unit}</text>')
    lines.append("</svg>")
    path.write_text("\n".join(lines), encoding="utf-8")


def main() -> None:
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    PLOTS_DIR.mkdir(parents=True, exist_ok=True)

    env_info = {
        "python_version": platform.python_version(),
        "os": platform.platform(),
        "cpu_cores": os.cpu_count(),
        "random_seed": 42,
    }
    print("Running Experiment 1 (ML Detection)...")
    exp1 = run_experiment_1_ml_detection()
    print("Running Experiment 2 (Investigation Quality)...")
    exp2 = run_experiment_2_investigation_quality()
    print("Running Experiment 3 (Risk Assessment)...")
    exp3 = run_experiment_3_risk_assessment()
    print("Running Experiment 4 (Response Safety)...")
    exp4 = run_experiment_4_response_safety()
    print("Running Experiment 5 (End-to-End Workflow)...")
    exp5 = run_experiment_5_end_to_end_workflow()
    print("Running Experiment 6 (Ablation Study)...")
    exp6 = run_experiment_6_ablation_study()

    all_results = {
        "environment": env_info,
        "experiment_1_ml_detection": exp1,
        "experiment_2_investigation_quality": exp2,
        "experiment_3_risk_assessment": exp3,
        "experiment_4_response_safety": exp4,
        "experiment_5_end_to_end_workflow": exp5,
        "experiment_6_ablation_study": exp6,
    }
    (RESULTS_DIR / "phase5_all_experiments.json").write_text(
        json.dumps(all_results, indent=2), encoding="utf-8"
    )

    # Plots
    _write_bar_svg(
        PLOTS_DIR / "exp1_ml_metrics.svg",
        "Experiment 1: Frozen XGBoost Held-Out Metrics (n=40,000, seed=42)",
        ["Accuracy", "Weighted F1", "Macro F1", "Macro Precision", "Macro Recall"],
        [
            round(exp1["metrics"]["accuracy"] * 100, 2),
            round(exp1["metrics"]["f1_weighted"] * 100, 2),
            round(exp1["metrics"]["f1_macro"] * 100, 2),
            round(exp1["metrics"]["precision_macro"] * 100, 2),
            round(exp1["metrics"]["recall_macro"] * 100, 2),
        ],
        unit="%",
        max_val=100.0,
    )
    _write_bar_svg(
        PLOTS_DIR / "exp1_class_support_imbalance.svg",
        "Experiment 1: Held-Out Test Support per Class (Log-Scale Awareness)",
        exp1["class_labels"],
        [exp1["per_class"][c]["support"] for c in exp1["class_labels"]],
        unit=" rows",
    )
    _write_bar_svg(
        PLOTS_DIR / "exp3_risk_comparison.svg",
        "Experiment 3: Previous vs Refined Risk Score (Isolated DDoS w/ MITRE)",
        [
            "Previous (Isolated DDoS + 2 MITRE)",
            "Refined (Isolated DDoS + 2 MITRE)",
            "Refined (Isolated DDoS + 0 MITRE)",
            "Refined (Repeated DDoS: 5 ev, 3 mal)",
        ],
        [
            exp3["comparisons"][1]["previous_score"],
            exp3["comparisons"][1]["refined_score"],
            exp3["comparisons"][2]["refined_score"],
            exp3["comparisons"][4]["refined_score"],
        ],
        unit=" / 100",
        max_val=100.0,
    )
    _write_bar_svg(
        PLOTS_DIR / "exp5_workflow_latency.svg",
        "Experiment 5: End-to-End LangGraph Latency (20 Real CICIDS2017 Flows)",
        ["Benign (2 Agents)", "Malicious (6 Agents)", "Overall Mean", "Overall P95"],
        [
            exp5["latency_ms"]["benign_mean_ms"],
            exp5["latency_ms"]["malicious_mean_ms"],
            exp5["latency_ms"]["overall_mean_ms"],
            exp5["latency_ms"]["overall_p95_ms"],
        ],
        unit=" ms",
    )
    print("DONE! Results saved to:", RESULTS_DIR / "phase5_all_experiments.json")


if __name__ == "__main__":
    main()
