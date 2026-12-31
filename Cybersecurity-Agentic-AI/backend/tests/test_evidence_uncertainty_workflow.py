"""Regression tests for evidence-based unknown/uncertain handling & workflow routing."""

import sys
from pathlib import Path
from unittest.mock import patch

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from agents.detection_agent import ThreatDetectionAgent  # noqa: E402
from database.connection import Base  # noqa: E402
from database.models import Incident, ResponseAction  # noqa: E402
from ml.predict import load_trained_bundle  # noqa: E402
from orchestrator.workflow import execute_and_persist_workflow  # noqa: E402


@pytest.fixture()
def isolated_db():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(bind=engine)
    db = TestingSessionLocal()
    try:
        yield db
    finally:
        db.close()


def test_low_coverage_high_benign_prob_still_short_circuits(isolated_db):
    """Low feature coverage alone without conflicting probability or IDS alert must not trigger uncertain incident."""
    agent = ThreatDetectionAgent()
    fake_pred = {
        "model_name": "XGBClassifier",
        "model_version": "1.0.0",
        "algorithm": "xgboost",
        "predicted_label": "BENIGN",
        "attack_category": "BENIGN",
        "is_malicious": False,
        "confidence": 0.91,
        "class_probabilities": {"BENIGN": 0.91, "DDoS": 0.09},
        "inference_time_ms": 1.0,
        "total_feature_count": 77,
        "populated_feature_count": 6,
        "imputed_feature_count": 71,
        "feature_coverage_percentage": 7.79,
        "incomplete_feature_coverage": True,
        "low_feature_coverage": True,
        "feature_coverage_warning": "Low feature coverage",
    }
    with patch("agents.detection_agent.predict_event", return_value=fake_pred):
        res = agent.run({"source_type": "api", "raw_features": {}})

    assert res["predicted_label"] == "BENIGN"
    assert res["evidence_status"] == "sufficient"
    assert res["should_investigate"] is False


def test_low_coverage_with_ambiguous_probs_routes_to_investigation_and_blocks_auto_response(isolated_db):
    """Low coverage + >=20% non-benign probability preserves BENIGN label, routes to investigation, blocks auto-approval."""
    bundle = load_trained_bundle()
    medians = bundle["imputer"].statistics_
    full_features = {col: float(val) for col, val in zip(bundle["feature_columns"], medians)}

    ambiguous_pred = {
        "model_name": "XGBClassifier",
        "model_version": "1.0.0",
        "algorithm": "xgboost",
        "predicted_label": "BENIGN",
        "attack_category": "BENIGN",
        "is_malicious": False,
        "confidence": 0.62,
        "class_probabilities": {"BENIGN": 0.62, "PortScan": 0.25, "DDoS": 0.13},
        "inference_time_ms": 1.2,
        "total_feature_count": 77,
        "populated_feature_count": 10,
        "imputed_feature_count": 67,
        "feature_coverage_percentage": 12.99,
        "incomplete_feature_coverage": True,
        "low_feature_coverage": True,
        "feature_coverage_warning": "Low feature coverage (10/77)",
    }

    with patch("agents.detection_agent.predict_event", return_value=ambiguous_pred):
        wf_res = execute_and_persist_workflow(
            raw_event={
                "source_ip": "198.51.100.42",
                "destination_ip": "10.0.0.50",
                "destination_port": 22,
                "protocol": "TCP",
                "raw_features": full_features,
            },
            db=isolated_db,
            source_type="api",
        )

    assert wf_res["detection"]["predicted_label"] == "BENIGN"
    assert wf_res["detection"]["evidence_status"] == "insufficient_or_conflicting"
    assert wf_res["detection"]["uncertainty_reason"]
    assert wf_res["investigation"] is not None
    assert wf_res["risk_assessment"] is not None
    assert wf_res["response_action"]["requires_approval"] is True
    assert wf_res["response_action"]["approval_status"] == "pending"
    assert wf_res["response_action"]["execution_status"] != "simulated"

    inc = isolated_db.query(Incident).first()
    act = isolated_db.query(ResponseAction).first()
    assert inc is not None
    assert act is not None
    assert act.approval_status == "pending"
    assert act.requires_approval is True


def test_malicious_low_margin_blocks_auto_approval(isolated_db):
    """Malicious prediction with close top-2 probability margin preserves label and requires human approval."""
    bundle = load_trained_bundle()
    medians = bundle["imputer"].statistics_
    full_features = {col: float(val) for col, val in zip(bundle["feature_columns"], medians)}

    close_mal_pred = {
        "model_name": "XGBClassifier",
        "model_version": "1.0.0",
        "algorithm": "xgboost",
        "predicted_label": "Web Attack - XSS",
        "attack_category": "Web Attack",
        "is_malicious": True,
        "confidence": 0.48,
        "class_probabilities": {"Web Attack - XSS": 0.48, "Web Attack - Brute Force": 0.44, "BENIGN": 0.08},
        "inference_time_ms": 1.1,
        "total_feature_count": 77,
        "populated_feature_count": 77,
        "imputed_feature_count": 0,
        "feature_coverage_percentage": 100.0,
        "incomplete_feature_coverage": False,
        "low_feature_coverage": False,
        "feature_coverage_warning": None,
    }

    with patch("agents.detection_agent.predict_event", return_value=close_mal_pred):
        wf_res = execute_and_persist_workflow(
            raw_event={
                "source_ip": "198.51.100.77",
                "destination_ip": "10.0.0.80",
                "destination_port": 443,
                "protocol": "TCP",
                "raw_features": full_features,
            },
            db=isolated_db,
            source_type="api",
        )

    assert wf_res["detection"]["predicted_label"] == "Web Attack - XSS"
    assert wf_res["detection"]["evidence_status"] == "insufficient_or_conflicting"
    assert wf_res["response_action"]["requires_approval"] is True
    assert wf_res["response_action"]["approval_status"] == "pending"


def test_e2e_benign_ddos_portscan_conflict_approval_rejection_rbac(isolated_db):
    """End-to-end validation: BENIGN, DDoS, PortScan, ML/IDS conflict, RBAC, approval, rejection, audit."""
    from fastapi.testclient import TestClient
    from database.connection import get_db
    from database.models import ApprovalAuditLog
    from main import app
    from sqlalchemy.orm import sessionmaker

    engine = isolated_db.get_bind()
    SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

    def override_get_db():
        s = SessionLocal()
        try:
            yield s
        finally:
            s.close()

    app.dependency_overrides[get_db] = override_get_db
    try:
        client = TestClient(app)
        admin_reg = client.post(
            "/api/auth/register",
            json={"username": "e2e_admin", "email": "e2e_admin@example.edu", "password": "StrongPassword123", "role": "admin"},
        )
        assert admin_reg.status_code == 201, admin_reg.text
        analyst_reg = client.post(
            "/api/auth/register",
            json={"username": "e2e_analyst", "email": "e2e_analyst@example.edu", "password": "StrongPassword123", "role": "analyst"},
        )
        assert analyst_reg.status_code == 201, analyst_reg.text

        admin_hdr = {"Authorization": f"Bearer {client.post('/api/auth/login', json={'username_or_email': 'e2e_admin', 'password': 'StrongPassword123'}).json()['access_token']}"}
        analyst_hdr = {"Authorization": f"Bearer {client.post('/api/auth/login', json={'username_or_email': 'e2e_analyst', 'password': 'StrongPassword123'}).json()['access_token']}"}

        bundle = load_trained_bundle()
        medians = bundle["imputer"].statistics_
        full_features = {col: float(val) for col, val in zip(bundle["feature_columns"], medians)}

        # 1. BENIGN short-circuits without creating an incident
        benign_pred = {
            "model_name": "XGBClassifier", "model_version": "1.0.0", "algorithm": "xgboost",
            "predicted_label": "BENIGN", "attack_category": "BENIGN", "is_malicious": False,
            "confidence": 0.99, "class_probabilities": {"BENIGN": 0.99, "DDoS": 0.01},
            "inference_time_ms": 1.0, "total_feature_count": 77, "populated_feature_count": 77,
            "imputed_feature_count": 0, "feature_coverage_percentage": 100.0,
            "incomplete_feature_coverage": False, "low_feature_coverage": False, "feature_coverage_warning": None,
        }
        with patch("agents.detection_agent.predict_event", return_value=benign_pred):
            b_res = execute_and_persist_workflow(
                raw_event={"source_ip": "10.0.0.1", "destination_ip": "10.0.0.2", "destination_port": 443, "raw_features": full_features},
                db=isolated_db,
                source_type="api",
            )
        assert b_res["incident_id"] is None

        # 2. DDoS (global IP) creates incident, requires admin approval, analyst cannot approve, admin approves -> simulated
        ddos_pred = {
            "model_name": "XGBClassifier", "model_version": "1.0.0", "algorithm": "xgboost",
            "predicted_label": "DDoS", "attack_category": "DDoS", "is_malicious": True,
            "confidence": 0.97, "class_probabilities": {"DDoS": 0.97, "BENIGN": 0.03},
            "inference_time_ms": 1.0, "total_feature_count": 77, "populated_feature_count": 77,
            "imputed_feature_count": 0, "feature_coverage_percentage": 100.0,
            "incomplete_feature_coverage": False, "low_feature_coverage": False, "feature_coverage_warning": None,
        }
        with patch("agents.detection_agent.predict_event", return_value=ddos_pred):
            d_res = execute_and_persist_workflow(
                raw_event={"source_ip": "8.8.8.8", "destination_ip": "10.0.0.5", "destination_port": 80, "raw_features": full_features},
                db=isolated_db,
                source_type="api",
            )
        ddos_inc_id = d_res["incident_id"]
        assert ddos_inc_id is not None

        # Analyst RBAC blocked
        assert client.post(f"/api/incidents/{ddos_inc_id}/approve", json={"reason": "test"}, headers=analyst_hdr).status_code == 403
        assert client.post(f"/api/incidents/{ddos_inc_id}/reject", json={"reason": "test"}, headers=analyst_hdr).status_code == 403

        # Admin approves -> simulated only
        app_resp = client.post(f"/api/incidents/{ddos_inc_id}/approve", json={"reason": "Verified DDoS"}, headers=admin_hdr)
        assert app_resp.status_code == 200, app_resp.text
        app_data = app_resp.json()
        assert app_data["is_actual_containment"] is False
        assert app_data["actions"][0]["approval_status"] == "approved"
        assert app_data["actions"][0]["execution_status"] == "simulated"
        assert app_data["actions"][0]["details"]["simulation_mode"] is True

        # 3. PortScan (global IP) -> admin rejects -> rejected response cannot execute
        ps_pred = {
            "model_name": "XGBClassifier", "model_version": "1.0.0", "algorithm": "xgboost",
            "predicted_label": "PortScan", "attack_category": "PortScan", "is_malicious": True,
            "confidence": 0.96, "class_probabilities": {"PortScan": 0.96, "BENIGN": 0.04},
            "inference_time_ms": 1.0, "total_feature_count": 77, "populated_feature_count": 77,
            "imputed_feature_count": 0, "feature_coverage_percentage": 100.0,
            "incomplete_feature_coverage": False, "low_feature_coverage": False, "feature_coverage_warning": None,
        }
        with patch("agents.detection_agent.predict_event", return_value=ps_pred):
            p_res = execute_and_persist_workflow(
                raw_event={"source_ip": "93.184.216.34", "destination_ip": "10.0.0.6", "destination_port": 22, "raw_features": full_features},
                db=isolated_db,
                source_type="api",
            )
        ps_inc_id = p_res["incident_id"]
        rej_resp = client.post(f"/api/incidents/{ps_inc_id}/reject", json={"reason": "Authorized scanner"}, headers=admin_hdr)
        assert rej_resp.status_code == 200, rej_resp.text
        assert rej_resp.json()["incident_status"] == "rejected"
        ps_det = client.get(f"/api/incidents/{ps_inc_id}", headers=admin_hdr).json()
        assert ps_det["response_actions"][0]["approval_status"] == "rejected"
        assert ps_det["response_actions"][0]["execution_status"] != "simulated"

        # Rejected incident cannot be re-approved/executed
        re_app = client.post(f"/api/incidents/{ps_inc_id}/approve", json={"reason": "retry"}, headers=admin_hdr)
        assert re_app.status_code in (400, 409)

        # 4. ML/IDS conflict surfaces evidence_status & uncertainty_reason in GET /api/incidents/{id}
        with patch("agents.detection_agent.predict_event", return_value=benign_pred):
            c_res = execute_and_persist_workflow(
                raw_event={
                    "source_ip": "198.51.100.30",
                    "destination_ip": "10.0.0.7",
                    "destination_port": 443,
                    "source_type": "suricata",
                    "label_provenance": "ids_alert",
                    "alert_signature": "ET EXPLOIT Test Signature",
                    "raw_features": full_features,
                },
                db=isolated_db,
                source_type="suricata",
            )
        c_inc_id = c_res["incident_id"]
        det_resp = client.get(f"/api/incidents/{c_inc_id}", headers=analyst_hdr)
        assert det_resp.status_code == 200, det_resp.text
        payload = det_resp.json()
        assert payload["is_actual_containment"] is False
        assert payload["evidence_assessment"]["evidence_status"] == "insufficient_or_conflicting"
        assert payload["evidence_assessment"]["uncertainty_reason"]
        assert payload["evidence_assessment"]["ids_evidence"]["ids_alert_present"] is True
        assert payload["evidence_assessment"]["evidence_conflict"]["ml_ids_conflict"] is True

        # Audit logs recorded for workflow + admin decisions
        audits = isolated_db.query(ApprovalAuditLog).all()
        assert len(audits) >= 5
    finally:
        app.dependency_overrides.clear()
