"""Tests for the separate NLP-based cybersecurity incident text classifier and API."""

import hashlib

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from database.connection import Base, get_db
from main import app
from ml.nlp_classifier import analyze_incident_description, load_nlp_bundle
from ml.predict import get_active_model_path
from services.auth_service import create_access_token

EXPECTED_FROZEN_XGB_SHA256 = (
    "80249007AD4D7AB6A78584CE3E5E615A7DA2DB9B39E761C3F7F7226779BAB8DE"
)


@pytest.fixture()
def auth_client():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

    from database.models import User

    with TestingSessionLocal() as db:
        u = User(
            username="nlp_tester",
            email="nlp@example.com",
            full_name="NLP Tester",
            hashed_password="x",
            role="analyst",
            is_active=True,
        )
        db.add(u)
        db.commit()
        db.refresh(u)
        token = create_access_token(
            subject=str(u.id),
            extra_claims={"username": u.username, "role": u.role},
        )

    def override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    yield TestClient(app), {"Authorization": f"Bearer {token}"}
    app.dependency_overrides.clear()


@pytest.mark.parametrize(
    "description,expected_category,expected_result",
    [
        (
            "Thousands of hijacked home routers across multiple continents are flooding our web cluster with simultaneous HTTP requests, making the site unreachable.",
            "DDoS",
            "Likely Malicious",
        ),
        (
            "A single external IP address is opening slow incomplete connections from one machine to exhaust Apache threads on our portal.",
            "DoS",
            "Likely Malicious",
        ),
        (
            "Repeated failed password guesses against the employee SSH login service triggered account lockouts.",
            "Brute Force",
            "Likely Malicious",
        ),
        (
            "Malicious SQL UNION SELECT queries were typed into the search field to dump customer database tables.",
            "Web Attack – SQL Injection",
            "Likely Malicious",
        ),
        (
            "An intruder injected JavaScript script tags into forum comments so victim browsers execute code and leak session cookies.",
            "Web Attack – XSS",
            "Likely Malicious",
        ),
        (
            "An external scanner systematically probed hundreds of closed and open TCP ports across our perimeter servers.",
            "PortScan",
            "Likely Malicious",
        ),
        (
            "Compromised office desktops are beaconing every minute to a remote C2 domain to fetch automated botnet commands.",
            "Bot",
            "Likely Malicious",
        ),
        (
            "An intruder used a stolen employee account to move laterally between internal servers and steal confidential files.",
            "Infiltration",
            "Likely Malicious",
        ),
        (
            "Employees accessed the approved HR portal with valid accounts and downloaded routine PDF policies with normal latency.",
            "BENIGN",
            "Benign",
        ),
        (
            "Users are browsing the company website normally without any issues or errors.",
            "BENIGN",
            "Benign",
        ),
        (
            "Someone is trying many passwords to break into an account.",
            "Brute Force",
            "Likely Malicious",
        ),
    ],
)
def test_nlp_classifier_unseen_descriptions(description, expected_category, expected_result):
    """Verify trained NLP model generalizes to unseen paraphrased incident descriptions."""
    res = analyze_incident_description(description)
    assert res["detected_attack_type"] == expected_category
    assert res["classification_result"] == expected_result
    assert res["model_info"]["is_xgboost_flow_model"] is False
    assert isinstance(res["nlp_probability"], float)
    assert 0.0 < res["nlp_probability"] <= 1.0
    assert len(res["recommended_steps"]) >= 2
    assert len(res["supporting_observations"]) >= 2


def test_nlp_classifier_uncertainty_and_conflict_handling():
    """Verify short, out-of-vocabulary, and conflicting descriptions return UNCERTAIN without fake scores."""
    short_res = analyze_incident_description("attack")
    assert short_res["detected_attack_type"] == "UNCERTAIN"
    assert short_res["classification_result"] == "UNCERTAIN"
    assert short_res["nlp_probability"] is None

    oov_res = analyze_incident_description("qwertyuiop asdfghjkl zxcvbnm mnbvcxz")
    assert oov_res["detected_attack_type"] == "UNCERTAIN"
    assert oov_res["nlp_probability"] is None

    ambiguous_res = analyze_incident_description(
        "Some traffic was noticed on the network today and someone asked about it."
    )
    assert ambiguous_res["detected_attack_type"] in {"UNCERTAIN", "BENIGN"}

    conflicting_res = analyze_incident_description(
        "An attacker entered SQL UNION SELECT commands into the login form while also running an nmap port scan across ports 22 and 80."
    )
    assert conflicting_res["detected_attack_type"] in {
        "UNCERTAIN",
        "Web Attack – SQL Injection",
        "PortScan",
    }
    if conflicting_res["detected_attack_type"] == "UNCERTAIN":
        assert conflicting_res["uncertain_reason"]


def test_nlp_leak_free_evaluation_and_frozen_xgb_preserved():
    """Verify zero train/test overlap in NLP evaluation and unchanged frozen XGBoost SHA-256."""
    bundle = load_nlp_bundle()
    ev = bundle["evaluation"]
    assert ev["is_xgboost_flow_model"] is False
    assert ev["dataset_summary"]["train_test_overlap"] == 0
    assert ev["test_metrics"]["macro_f1"] >= 0.80
    assert len(ev["confusion_matrix"]) == 9

    xgb_sha = hashlib.sha256(get_active_model_path().read_bytes()).hexdigest().upper()
    assert xgb_sha == EXPECTED_FROZEN_XGB_SHA256


def test_nlp_api_endpoints_and_auth(auth_client):
    """Verify POST /api/ml/analyze-text and GET /api/ml/nlp-evaluation enforce auth and return valid payloads."""
    client, headers = auth_client
    assert client.post("/api/ml/analyze-text", json={"description": "test"}).status_code == 401
    assert client.get("/api/ml/nlp-evaluation").status_code == 401

    resp = client.post(
        "/api/ml/analyze-text",
        headers=headers,
        json={
            "description": "An external IP is probing sequential TCP ports across our servers to map exposed services."
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["detected_attack_type"] == "PortScan"
    assert body["classification_result"] == "Likely Malicious"
    assert body["model_info"]["is_xgboost_flow_model"] is False

    eval_resp = client.get("/api/ml/nlp-evaluation", headers=headers)
    assert eval_resp.status_code == 200
    assert eval_resp.json()["dataset_summary"]["train_test_overlap"] == 0
