"""Health and security header tests."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings


def test_health_endpoint_returns_ok_and_security_headers(client: TestClient) -> None:
    response = client.get("/api/v1/health")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["database"] == "connected"
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"


def test_postgres_url_normalization_and_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = Settings(
        _env_file=None,  # type: ignore[call-arg]
        app_env="testing",
        jwt_secret_key="pytest-secret-key-with-sufficient-entropy-0987654321",
        database_url="postgres://user:pass@ep-cool-123.us-east-1.aws.neon.tech/neondb",
    )
    assert cfg.database_url.startswith("postgresql://")

    monkeypatch.setenv("POSTGRES_URL", "postgres://user:pass@neon.tech/db")
    monkeypatch.delenv("DATABASE_URL", raising=False)
    fallback_cfg = Settings(
        _env_file=None,  # type: ignore[call-arg]
        app_env="testing",
        jwt_secret_key="pytest-secret-key-with-sufficient-entropy-0987654321",
        database_url="",
    )
    assert fallback_cfg.database_url == "postgresql://user:pass@neon.tech/db"
