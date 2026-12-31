"""Authentication API router for user registration, login, and current profile."""

from datetime import datetime
import logging
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, ConfigDict, EmailStr, Field
from sqlalchemy import func, or_
from sqlalchemy.exc import IntegrityError, OperationalError, SQLAlchemyError
from sqlalchemy.orm import Session

from database.connection import get_db
from database.models import User
from security.sanitizer import sanitize_exception
from services.auth_service import (
    create_access_token,
    get_current_user,
    hash_password,
    verify_password,
)

logger = logging.getLogger("cybersecurity_soc.auth")
router = APIRouter(prefix="/api/auth", tags=["Authentication"])


class RegisterRequest(BaseModel):
    """Payload for creating a new SOC user account."""

    username: str = Field(min_length=3, max_length=64, pattern=r"^[a-zA-Z0-9_.-]+$")
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)
    full_name: str | None = Field(default=None, max_length=128)
    role: Literal["analyst", "admin"] = "analyst"


class LoginRequest(BaseModel):
    """Payload for logging in with username or email."""

    username_or_email: str = Field(min_length=3, max_length=255)
    password: str = Field(min_length=1, max_length=128)


class UserResponse(BaseModel):
    """Public user representation (never exposes password hashes)."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    username: str
    email: str
    full_name: str | None
    role: str
    is_active: bool
    created_at: datetime


class TokenResponse(BaseModel):
    """JWT access token response paired with user profile."""

    access_token: str
    token_type: str = "bearer"
    user: UserResponse


@router.post("/register", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
def register_user(payload: RegisterRequest, db: Session = Depends(get_db)) -> UserResponse:
    """Register a new analyst or administrator account."""
    normalized_username = payload.username.strip()
    normalized_email = payload.email.lower()
    normalized_full_name = payload.full_name.strip() if payload.full_name and payload.full_name.strip() else None

    try:
        existing = (
            db.query(User)
            .filter(or_(User.username == normalized_username, func.lower(User.email) == normalized_email))
            .first()
        )
    except OperationalError as exc:
        logger.error("Database unavailable during registration lookup: %s", sanitize_exception(exc))
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database connection is unavailable. Verify PostgreSQL configuration and restart the backend.",
        ) from exc
    except SQLAlchemyError as exc:
        logger.error("Database error during registration lookup: %s", sanitize_exception(exc))
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to check existing user accounts.",
        ) from exc

    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A user with that username or email already exists.",
        )

    user = User(
        username=normalized_username,
        email=normalized_email,
        full_name=normalized_full_name,
        hashed_password=hash_password(payload.password),
        role=payload.role,
        is_active=True,
    )
    try:
        db.add(user)
        db.commit()
        db.refresh(user)
    except IntegrityError as exc:
        db.rollback()
        logger.warning("Duplicate registration conflict for username=%s: %s", normalized_username, sanitize_exception(exc))
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A user with that username or email already exists.",
        ) from exc
    except OperationalError as exc:
        db.rollback()
        logger.error("Database unavailable during registration commit: %s", sanitize_exception(exc))
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database connection is unavailable. Verify PostgreSQL configuration and restart the backend.",
        ) from exc
    except SQLAlchemyError as exc:
        db.rollback()
        logger.error("Database error during user registration: %s", sanitize_exception(exc))
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to persist new user account.",
        ) from exc

    logger.info("Registered user account: id=%s username=%s role=%s", user.id, user.username, user.role)
    return UserResponse.model_validate(user)


@router.post("/login", response_model=TokenResponse)
def login_user(payload: LoginRequest, db: Session = Depends(get_db)) -> TokenResponse:
    """Authenticate an existing user and issue a JWT bearer token."""
    identifier = payload.username_or_email.strip()
    user = (
        db.query(User)
        .filter(or_(User.username == identifier, User.email == identifier.lower()))
        .first()
    )
    if user is None or not verify_password(payload.password, user.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username/email or password.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is disabled.",
        )

    token = create_access_token(
        subject=str(user.id),
        extra_claims={"username": user.username, "role": user.role},
    )
    return TokenResponse(
        access_token=token,
        user=UserResponse.model_validate(user),
    )


@router.get("/me", response_model=UserResponse)
def get_me(current_user: User = Depends(get_current_user)) -> UserResponse:
    """Return the authenticated user's profile."""
    return UserResponse.model_validate(current_user)


def _require_admin_user(current_user: User = Depends(get_current_user)) -> User:
    """Enforce administrator role for user-management endpoints."""
    if (current_user.role or "").strip().lower() != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrator privileges are required to manage user accounts.",
        )
    return current_user


class UserAccessUpdateRequest(BaseModel):
    """Administrator payload for updating a user's role or active status."""

    role: Literal["analyst", "admin"] | None = None
    is_active: bool | None = None


@router.get("/users", response_model=list[UserResponse])
def list_users(
    db: Session = Depends(get_db),
    _admin_user: User = Depends(_require_admin_user),
) -> list[UserResponse]:
    """List registered SOC user accounts without exposing password hashes (admin only)."""
    users = db.query(User).order_by(User.id.asc()).all()
    return [UserResponse.model_validate(u) for u in users]


@router.patch("/users/{user_id}", response_model=UserResponse)
def update_user_access(
    user_id: int,
    payload: UserAccessUpdateRequest,
    db: Session = Depends(get_db),
    admin_user: User = Depends(_require_admin_user),
) -> UserResponse:
    """Update a user's role or active status safely (admin only)."""
    if payload.role is None and payload.is_active is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Provide at least one field ('role' or 'is_active') to update.",
        )

    target = db.get(User, user_id)
    if target is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User account not found.")

    if target.id == admin_user.id:
        if payload.role is not None and payload.role != "admin":
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Administrators cannot demote their own account.",
            )
        if payload.is_active is False:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Administrators cannot disable their own account.",
            )

    if payload.role is not None:
        target.role = payload.role
    if payload.is_active is not None:
        target.is_active = payload.is_active

    try:
        db.commit()
        db.refresh(target)
    except SQLAlchemyError as exc:
        db.rollback()
        logger.error("Failed updating user_id=%s: %s", user_id, sanitize_exception(exc))
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to update user account.",
        ) from exc

    logger.info(
        "Admin user_id=%s updated target user_id=%s (role=%s, is_active=%s)",
        admin_user.id,
        target.id,
        target.role,
        target.is_active,
    )
    return UserResponse.model_validate(target)
