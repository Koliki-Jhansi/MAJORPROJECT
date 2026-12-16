"""PostgreSQL connection management, SQLAlchemy Base, and session dependencies."""

import logging
from typing import Any, Generator

from fastapi import HTTPException, status
from sqlalchemy import Engine, create_engine, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from config import get_settings
from security.sanitizer import sanitize_exception

logger = logging.getLogger("cybersecurity_soc.database")


class Base(DeclarativeBase):
    """Declarative base class shared by all ORM models."""


engine: Engine | None = None
SessionLocal: sessionmaker[Session] | None = None


def configure_engine(database_url: str | None = None) -> Engine | None:
    """Create or refresh the SQLAlchemy engine and session factory from a DB URL."""
    global engine, SessionLocal

    url = database_url or get_settings().resolved_database_url
    if not url:
        engine = None
        SessionLocal = None
        return None

    connect_args = {"check_same_thread": False} if url.startswith("sqlite") else {}
    engine = create_engine(
        url,
        pool_pre_ping=True,
        connect_args=connect_args,
    )
    SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    return engine


def dispose_engine() -> None:
    """Dispose active SQLAlchemy engine connection pool cleanly."""
    global engine, SessionLocal
    if engine is not None:
        engine.dispose()
        engine = None
        SessionLocal = None


def check_db_connection() -> dict[str, Any]:
    """Verify live database connectivity without mutating schema."""
    settings = get_settings()
    if engine is None:
        configure_engine(settings.resolved_database_url)

    if engine is None:
        return {
            "configured": False,
            "connected": False,
            "status": "not_configured",
            "detail": (
                "PostgreSQL credentials are not configured. Copy .env.example to .env, "
                "set POSTGRES_PASSWORD / DATABASE_URL, and create database "
                f"'{settings.postgres_db}'."
            ),
        }

    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        return {
            "configured": True,
            "connected": True,
            "status": "connected",
            "database": settings.postgres_db,
            "host": settings.postgres_host,
            "port": settings.postgres_port,
            "detail": None,
        }
    except SQLAlchemyError as exc:
        safe_detail = sanitize_exception(exc)
        logger.warning("Database connectivity check failed: %s", safe_detail)
        return {
            "configured": True,
            "connected": False,
            "status": "connection_failed",
            "database": settings.postgres_db,
            "host": settings.postgres_host,
            "port": settings.postgres_port,
            "detail": safe_detail,
        }


def init_db() -> dict[str, Any]:
    """Verify PostgreSQL connectivity and create all ORM tables if configured."""
    # Import models to ensure every table is registered on Base.metadata.
    import database.models  # noqa: F401

    status_info = check_db_connection()
    if not status_info["connected"] or engine is None:
        return status_info

    try:
        Base.metadata.create_all(bind=engine)
        status_info["tables_initialized"] = sorted(Base.metadata.tables.keys())
        logger.info(
            "Database schema initialized (%d tables).",
            len(status_info["tables_initialized"]),
        )
    except SQLAlchemyError as exc:
        safe_detail = sanitize_exception(exc)
        logger.error("Failed creating database tables: %s", safe_detail)
        status_info["connected"] = False
        status_info["status"] = "schema_init_failed"
        status_info["detail"] = safe_detail

    return status_info


def get_db() -> Generator[Session, None, None]:
    """FastAPI dependency yielding a scoped SQLAlchemy session."""
    if SessionLocal is None:
        configure_engine()

    if SessionLocal is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=(
                "PostgreSQL database is not configured yet. Configure .env with valid "
                "POSTGRES_PASSWORD / DATABASE_URL credentials and restart the server."
            ),
        )

    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
