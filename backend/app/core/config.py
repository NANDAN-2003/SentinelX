"""Application configuration loaded from environment variables."""

from __future__ import annotations

import logging
import os
import secrets
from functools import lru_cache
from pathlib import Path
from typing import List, Optional

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

logger = logging.getLogger(__name__)

BACKEND_DIR = Path(__file__).resolve().parents[2]
REPO_ROOT = BACKEND_DIR.parent


def _resolve_env_files() -> tuple[str, ...]:
    candidates = [REPO_ROOT / ".env", BACKEND_DIR / ".env"]
    return tuple(str(path) for path in candidates if path.exists())


def _normalize_postgres_scheme(url: str) -> str:
    if url.startswith("postgres://"):
        return "postgresql://" + url[len("postgres://") :]
    return url


def _default_database_url() -> str:
    for env_key in ("DATABASE_URL", "POSTGRES_URL"):
        candidate = (os.environ.get(env_key) or "").strip()
        if candidate:
            return _normalize_postgres_scheme(candidate)
    if os.environ.get("VERCEL") and not os.access(BACKEND_DIR, os.W_OK):
        return "sqlite:////tmp/sentinelx.db"
    return f"sqlite:///{(BACKEND_DIR / 'sentinelx.db').as_posix()}"


class Settings(BaseSettings):
    """Typed runtime settings for SentinelX."""

    model_config = SettingsConfigDict(
        env_file=_resolve_env_files(),
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    app_name: str = "SentinelX"
    app_env: str = "development"
    app_host: str = "127.0.0.1"
    app_port: int = 8001
    log_level: str = "INFO"

    database_url: str = Field(default_factory=_default_database_url)

    jwt_secret_key: str = Field(default="")
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 60
    rate_limit_login_max_attempts: int = 20
    rate_limit_login_window_seconds: int = 60
    rate_limit_splunk_max_requests: int = 30
    rate_limit_splunk_window_seconds: int = 60
    rate_limit_validation_max_requests: int = 20
    rate_limit_validation_window_seconds: int = 60
    rate_limit_simulation_max_requests: int = 20
    rate_limit_simulation_window_seconds: int = 60

    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"

    bootstrap_admin_username: Optional[str] = None
    bootstrap_admin_email: Optional[str] = None
    bootstrap_admin_password: Optional[str] = None

    detections_dir: str = str(REPO_ROOT / "detections")
    mitre_csv_path: str = str(REPO_ROOT / "mitre" / "attack-mapping.csv")

    # Splunk config placeholders (validated cleanly without exposing secrets)
    splunk_base_url: str = "https://localhost:8089"
    splunk_auth_method: str = "token"
    splunk_token: str = ""
    splunk_username: str = ""
    splunk_password: str = ""
    splunk_verify_tls: bool = True
    splunk_tls_check_hostname: bool = True
    splunk_ca_bundle: str = ""
    splunk_default_index: str = "main"
    splunk_request_timeout_seconds: int = 30

    # Splunk HEC (optional, used for controlled synthetic log replay in Phase 4)
    splunk_hec_url: str = ""
    splunk_hec_token: str = ""
    splunk_hec_verify_tls: bool = True
    splunk_hec_tls_check_hostname: bool = True
    splunk_hec_ca_bundle: str = ""
    splunk_simulation_index: str = "sentinelx_sim"

    @field_validator("database_url", mode="before")
    @classmethod
    def _validate_database_url(cls, value: Optional[str]) -> str:
        raw = (value or "").strip()
        if not raw:
            return _default_database_url()
        return _normalize_postgres_scheme(raw)

    @field_validator("jwt_secret_key", mode="before")
    @classmethod
    def _validate_jwt_secret(cls, value: Optional[str]) -> str:
        raw = (value or "").strip()
        if not raw or raw.startswith("CHANGE_ME"):
            return ""
        return raw

    def model_post_init(self, __context: object) -> None:
        if not self.jwt_secret_key:
            if self.app_env.lower() == "production":
                raise ValueError(
                    "JWT_SECRET_KEY must be explicitly set to a strong secret in production."
                )
            # Ephemeral per-process secret for local dev/tests when env var is unset
            object.__setattr__(self, "jwt_secret_key", secrets.token_urlsafe(48))
            logger.warning(
                "JWT_SECRET_KEY is not set; using an ephemeral secret for this process."
            )

    @property
    def cors_origin_list(self) -> List[str]:
        origins = [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]
        for env_key in (
            "VERCEL_URL",
            "VERCEL_BRANCH_URL",
            "VERCEL_PROJECT_PRODUCTION_URL",
        ):
            host = (os.environ.get(env_key) or "").strip()
            if host:
                origin = host if host.startswith("http") else f"https://{host}"
                if origin not in origins:
                    origins.append(origin)
        return origins

    @property
    def resolved_detections_dir(self) -> Path:
        path = Path(self.detections_dir)
        return path if path.is_absolute() else (BACKEND_DIR / path).resolve()

    @property
    def resolved_mitre_csv_path(self) -> Path:
        path = Path(self.mitre_csv_path)
        return path if path.is_absolute() else (BACKEND_DIR / path).resolve()


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached Settings instance."""
    return Settings()
