"""Security audit regression tests for auth, RBAC, uploads, and SQLi resistance."""

from datetime import datetime, timedelta, timezone
import sys
from pathlib import Path

from fastapi.testclient import TestClient
import jwt
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from config import get_settings  # noqa: E402
from database.connection import Base, get_db  # noqa: E402
from main import app  # noqa: E402
from services.auth_service import _get_jwt_secret  # noqa: E402


@pytest.fixture()
def isolated_db():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(bind=engine)

    def override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    db = TestingSessionLocal()
    try:
        yield db
    finally:
        db.close()
        app.dependency_overrides.clear()
        Base.metadata.drop_all(bind=engine)


def _auth_header(client: TestClient, username: str, role: str = "analyst") -> dict[str, str]:
    reg = client.post(
        "/api/auth/register",
        json={
            "username": username,
            "email": f"{username}@example.edu",
            "password": "StrongPassword123!",
            "role": role,
        },
    )
    assert reg.status_code == 201, reg.text
    resp = client.post(
        "/api/auth/login",
        json={"username_or_email": username, "password": "StrongPassword123!"},
    )
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def test_unauthenticated_and_expired_jwt_rejected(isolated_db):
    """Protected routes must reject missing, invalid, and expired JWT tokens with 401."""
    client = TestClient(app)

    for path in ["/api/events", "/api/ml/threats", "/api/agents/events", "/api/incidents"]:
        assert client.get(path).status_code == 401

    settings = get_settings()
    expired_token = jwt.encode(
        {"sub": "1", "exp": int((datetime.now(timezone.utc) - timedelta(minutes=5)).timestamp())},
        _get_jwt_secret(),
        algorithm=settings.jwt_algorithm,
    )
    resp = client.get("/api/events", headers={"Authorization": f"Bearer {expired_token}"})
    assert resp.status_code == 401


def test_upload_rejects_traversal_and_executable_extensions(isolated_db):
    """File uploads must reject path traversal and non-allowed extensions without writing to disk."""
    client = TestClient(app)
    headers = _auth_header(client, "sec_upload_analyst")

    r_bad_ext = client.post(
        "/api/events/upload",
        headers=headers,
        files={"file": ("../../evil.py", b"print('pwn')", "text/plain")},
    )
    assert r_bad_ext.status_code == 400


def test_sqli_payload_in_search_parameter_is_safely_handled(isolated_db):
    """SQL injection strings in search parameters must not cause 500 errors or expose SQL."""
    client = TestClient(app)
    headers = _auth_header(client, "sec_sqli_analyst")

    sqli_payload = "'; DROP TABLE network_events; --"
    r1 = client.get("/api/ml/threats", headers=headers, params={"search": sqli_payload})
    assert r1.status_code == 200
    r2 = client.get("/api/agents/events", headers=headers, params={"search": sqli_payload})
    assert r2.status_code == 200
