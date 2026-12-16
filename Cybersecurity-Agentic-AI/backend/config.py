"""Centralized application configuration loaded from environment variables."""

from functools import lru_cache
import os
from pathlib import Path
from typing import List
from urllib.parse import quote_plus

from dotenv import load_dotenv
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = BACKEND_DIR.parent

# Load .env files if present without overriding explicit process environment variables.
load_dotenv(PROJECT_ROOT / ".env", override=False)
load_dotenv(BACKEND_DIR / ".env", override=False)


class Settings(BaseSettings):
    """Typed application settings backed by environment variables."""

    model_config = SettingsConfigDict(
        extra="ignore",
        case_sensitive=False,
    )

    # Application
    app_name: str = Field(default="Agentic AI Cybersecurity SOC")
    app_env: str = Field(default="development")
    debug: bool = Field(default=True)
    api_host: str = Field(default="0.0.0.0")
    api_port: int = Field(default=8000)
    cors_origins: str = Field(default="http://localhost:5173,http://127.0.0.1:5173")

    # PostgreSQL Database
    postgres_host: str = Field(default="localhost")
    postgres_port: int = Field(default=5432)
    postgres_db: str = Field(default="cybersecurity_agentic_ai")
    postgres_user: str = Field(default="postgres")
    postgres_password: str = Field(default="")
    database_url: str = Field(default="")

    # JWT Authentication
    jwt_secret_key: str = Field(default="")
    jwt_algorithm: str = Field(default="HS256")
    jwt_access_token_expire_minutes: int = Field(default=60)

    # LLM Configuration
    llm_provider: str = Field(default="none")
    llm_model: str = Field(default="gpt-4o-mini")
    llm_api_key: str = Field(default="")
    llm_base_url: str = Field(default="")
    ollama_base_url: str = Field(default="http://localhost:11434")
    ollama_model: str = Field(default="llama3.1")

    # Security & Risk Guardrails
    response_simulation_mode: bool = Field(default=True)
    require_human_approval_for_high_risk: bool = Field(default=True)
    risk_threshold_medium: int = Field(default=40)
    risk_threshold_high: int = Field(default=65)
    risk_threshold_critical: int = Field(default=85)

    # Paths & Upload Limits
    max_upload_size_mb: int = Field(default=200)
    dataset_dir: str = Field(default=str(BACKEND_DIR / "dataset"))
    trained_models_dir: str = Field(default=str(BACKEND_DIR / "trained_models"))
    ml_n_jobs: int = Field(default=2, ge=1, le=16)

    @property
    def cors_origin_list(self) -> List[str]:
        """Parse comma-separated CORS origins into a clean list."""
        origins = [item.strip() for item in self.cors_origins.split(",") if item.strip()]
        return origins or ["http://localhost:5173", "http://127.0.0.1:5173"]

    @property
    def resolved_database_url(self) -> str | None:
        """Return a usable SQLAlchemy DB URL, or None if credentials are not configured."""
        direct = (self.database_url or os.getenv("DATABASE_URL", "")).strip()
        if direct and "CHANGE_ME" not in direct:
            return direct

        pwd = self.postgres_password.strip()
        if (
            self.postgres_host.strip()
            and self.postgres_db.strip()
            and self.postgres_user.strip()
            and pwd
            and "CHANGE_ME" not in pwd
        ):
            encoded_user = quote_plus(self.postgres_user.strip())
            encoded_pwd = quote_plus(pwd)
            return (
                f"postgresql+psycopg://{encoded_user}:{encoded_pwd}"
                f"@{self.postgres_host.strip()}:{self.postgres_port}/{self.postgres_db.strip()}"
            )
        return None

    @property
    def env_file_present(self) -> bool:
        """Check whether a .env file exists at project root or backend directory."""
        return (PROJECT_ROOT / ".env").is_file() or (BACKEND_DIR / ".env").is_file()

    def _resolve_path(self, raw_path: str) -> Path:
        """Resolve absolute paths as-is and relative paths against PROJECT_ROOT."""
        candidate = Path(raw_path.strip())
        if candidate.is_absolute():
            return candidate.resolve()
        return (PROJECT_ROOT / candidate).resolve()

    @property
    def resolved_dataset_dir(self) -> Path:
        """Return resolved path to the dataset directory."""
        return self._resolve_path(self.dataset_dir)

    @property
    def resolved_trained_models_dir(self) -> Path:
        """Return resolved path to the trained models directory."""
        return self._resolve_path(self.trained_models_dir)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached application settings instance."""
    return Settings()
