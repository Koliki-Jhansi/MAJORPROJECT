"""Tests for administrator-only user management endpoints and RBAC enforcement."""

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from database.connection import Base, get_db
from main import app


@pytest.fixture()
def isolated_client():
    """Provide a TestClient backed by an isolated in-memory SQLite database."""
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

    def override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    yield TestClient(app)
    app.dependency_overrides.clear()


def _register_and_login(client: TestClient, username: str, role: str) -> tuple[int, dict[str, str]]:
    reg = client.post(
        "/api/auth/register",
        json={
            "username": username,
            "email": f"{username}@example.com",
            "password": "StrongPassword123!",
            "full_name": f"{username} User",
            "role": role,
        },
    )
    assert reg.status_code == 201, reg.text
    user_id = reg.json()["id"]

    login = client.post(
        "/api/auth/login",
        json={"username_or_email": username, "password": "StrongPassword123!"},
    )
    assert login.status_code == 200, login.text
    token = login.json()["access_token"]
    return user_id, {"Authorization": f"Bearer {token}"}


def test_admin_user_management_rbac_and_no_password_exposure(isolated_client: TestClient):
    """Verify /api/auth/users enforces admin RBAC, protects self-lockout, and never exposes hashes."""
    analyst_id, analyst_headers = _register_and_login(isolated_client, "um_analyst", "analyst")
    admin_id, admin_headers = _register_and_login(isolated_client, "um_admin", "admin")

    # Unauthenticated -> 401
    assert isolated_client.get("/api/auth/users").status_code == 401
    assert isolated_client.patch(f"/api/auth/users/{analyst_id}", json={"role": "admin"}).status_code == 401

    # Analyst -> 403
    assert isolated_client.get("/api/auth/users", headers=analyst_headers).status_code == 403
    assert (
        isolated_client.patch(
            f"/api/auth/users/{analyst_id}",
            headers=analyst_headers,
            json={"role": "admin"},
        ).status_code
        == 403
    )

    # Admin -> 200 and no hashed_password exposed
    res = isolated_client.get("/api/auth/users", headers=admin_headers)
    assert res.status_code == 200
    users = res.json()
    assert len(users) == 2
    for u in users:
        assert "hashed_password" not in u
        assert "password" not in u
        assert {"id", "username", "email", "role", "is_active", "created_at"}.issubset(u.keys())

    # Admin cannot demote or disable self -> 400
    self_demote = isolated_client.patch(
        f"/api/auth/users/{admin_id}",
        headers=admin_headers,
        json={"role": "analyst"},
    )
    assert self_demote.status_code == 400

    self_disable = isolated_client.patch(
        f"/api/auth/users/{admin_id}",
        headers=admin_headers,
        json={"is_active": False},
    )
    assert self_disable.status_code == 400

    # Admin can update analyst role and disable/re-enable analyst
    promote = isolated_client.patch(
        f"/api/auth/users/{analyst_id}",
        headers=admin_headers,
        json={"role": "admin"},
    )
    assert promote.status_code == 200
    assert promote.json()["role"] == "admin"

    disable = isolated_client.patch(
        f"/api/auth/users/{analyst_id}",
        headers=admin_headers,
        json={"is_active": False},
    )
    assert disable.status_code == 200
    assert disable.json()["is_active"] is False

    # Disabled user cannot log in or call protected endpoints
    blocked_login = isolated_client.post(
        "/api/auth/login",
        json={"username_or_email": "um_analyst", "password": "StrongPassword123!"},
    )
    assert blocked_login.status_code == 403
    assert isolated_client.get("/api/auth/me", headers=analyst_headers).status_code == 401
