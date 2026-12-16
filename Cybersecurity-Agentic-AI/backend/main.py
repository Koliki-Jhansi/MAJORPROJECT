"""FastAPI application entry point for the Agentic AI Cybersecurity SOC backend."""

from contextlib import asynccontextmanager
import importlib
import logging
import pkgutil
import sys
from pathlib import Path
from typing import Any

from fastapi import APIRouter, FastAPI
from fastapi.middleware.cors import CORSMiddleware

# Ensure backend directory is importable regardless of launch working directory.
BACKEND_DIR = Path(__file__).resolve().parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from config import get_settings  # noqa: E402
from database.connection import check_db_connection, dispose_engine, init_db  # noqa: E402

settings = get_settings()

logging.basicConfig(
    level="DEBUG" if settings.debug else "INFO",
    format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
)
logger = logging.getLogger("cybersecurity_soc.main")


def _register_available_routers(fastapi_app: FastAPI) -> list[str]:
    """Discover and mount all implemented APIRouter modules in backend/api without duplicates."""
    registered: list[str] = []
    seen_prefixes: set[str] = set()

    try:
        api_pkg = importlib.import_module("api")
    except Exception as exc:
        logger.warning("Could not inspect api package: %s", exc)
        return registered

    api_paths = getattr(api_pkg, "__path__", None)
    if not api_paths:
        return registered

    for module_info in sorted(pkgutil.iter_modules(api_paths), key=lambda m: m.name):
        module_name = f"api.{module_info.name}"
        try:
            module = importlib.import_module(module_name)
        except Exception as exc:
            logger.error("Failed importing router module %s: %s", module_name, exc)
            continue

        candidates = [
            getattr(module, attr_name, None)
            for attr_name in ("router", "response_router", "feedback_router")
        ]
        for router in candidates:
            if not isinstance(router, APIRouter):
                continue

            prefix = router.prefix or f"/api/{module_info.name}"
            if prefix in seen_prefixes:
                logger.warning("Skipping duplicate router prefix %s from %s", prefix, module_name)
                continue

            if router.prefix:
                fastapi_app.include_router(router)
            else:
                fastapi_app.include_router(router, prefix=prefix)

            seen_prefixes.add(prefix)
            registered.append(f"{module_info.name} ({prefix})")
            logger.info("Registered API router: %s -> %s", module_name, prefix)

    return registered


@asynccontextmanager
async def lifespan(fastapi_app: FastAPI):
    """Initialize database schema on startup and dispose connection pool on shutdown."""
    logger.info("Starting %s...", fastapi_app.title)
    db_status = init_db()
    fastapi_app.state.db_status = db_status
    logger.info(
        "Startup complete | registered_routers=%d | routers=%s | db_status=%s",
        len(fastapi_app.state.registered_routers),
        fastapi_app.state.registered_routers,
        db_status.get("status"),
    )
    try:
        yield
    finally:
        logger.info("Shutting down %s...", fastapi_app.title)
        dispose_engine()
        logger.info("Database engine connections disposed.")


app = FastAPI(
    title=settings.app_name,
    description=(
        "Autonomous multi-agent cybersecurity monitoring, ML intrusion detection, "
        "threat investigation, risk scoring, and policy-aware incident response API."
    ),
    version="0.2.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.state.db_status = {
    "configured": False,
    "connected": False,
    "status": "starting",
    "detail": None,
}
app.state.registered_routers = _register_available_routers(app)


def _build_health_payload() -> dict[str, Any]:
    """Build live service and database health payload."""
    db_status = check_db_connection()
    app.state.db_status = db_status
    configured = bool(db_status.get("configured"))
    connected = bool(db_status.get("connected"))
    overall_status = "degraded" if (configured and not connected) else "ok"

    return {
        "status": overall_status,
        "service": app.title,
        "version": app.version,
        "environment": settings.app_env,
        "database": db_status,
        "registered_routers": getattr(app.state, "registered_routers", []),
        "docs_url": "/docs",
    }


@app.get("/", tags=["Health"])
async def root_health_check() -> dict[str, Any]:
    """Root health-check endpoint reporting service and PostgreSQL readiness."""
    return _build_health_payload()


@app.get("/health", tags=["Health"])
async def health_check() -> dict[str, Any]:
    """Dedicated health-check endpoint reporting live database and router status."""
    return _build_health_payload()
