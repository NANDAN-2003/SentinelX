"""Pytest fixtures for SentinelX Phase 1 tests."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Dict, Generator

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session, sessionmaker

# Ensure test-safe environment before importing app modules
os.environ.setdefault("APP_ENV", "testing")
os.environ.setdefault("JWT_SECRET_KEY", "test-only-ephemeral-secret-key-for-pytest-suite-123456")

from app.core.config import Settings, get_settings  # noqa: E402
from app.core.rate_limit import login_rate_limiter  # noqa: E402
from app.db.base import Base  # noqa: E402
from app.db.session import build_engine, get_db  # noqa: E402
from app.main import create_app  # noqa: E402
from app.schemas.auth import UserCreateRequest  # noqa: E402
from app.services.auth_service import AuthService  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture()
def test_settings(tmp_path: Path) -> Settings:
    db_file = tmp_path / "test_sentinelx.db"
    return Settings(
        _env_file=None,  # type: ignore[call-arg]
        app_env="testing",
        database_url=f"sqlite:///{db_file.as_posix()}",
        jwt_secret_key="pytest-secret-key-with-sufficient-entropy-0987654321",
        detections_dir=str(REPO_ROOT / "detections"),
        mitre_csv_path=str(REPO_ROOT / "mitre" / "attack-mapping.csv"),
    )


@pytest.fixture()
def db_session(test_settings: Settings) -> Generator[Session, None, None]:
    engine = build_engine(test_settings.database_url)
    Base.metadata.create_all(bind=engine)
    TestingSessionLocal = sessionmaker(
        bind=engine, autocommit=False, autoflush=False, expire_on_commit=False
    )
    session = TestingSessionLocal()
    try:
        yield session
    finally:
        session.close()
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


@pytest.fixture()
def client(db_session: Session, test_settings: Settings) -> Generator[TestClient, None, None]:
    login_rate_limiter.reset()
    app = create_app()
    app.dependency_overrides[get_db] = lambda: db_session
    app.dependency_overrides[get_settings] = lambda: test_settings
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()


@pytest.fixture()
def seeded_users(db_session: Session, test_settings: Settings) -> Dict[str, str]:
    auth = AuthService(db_session, test_settings)
    users = {
        "admin": ("admin_user", "admin@sentinelx.local", "AdminPass!1234", "admin"),
        "engineer": ("eng_user", "eng@sentinelx.local", "EngineerPass!1234", "detection_engineer"),
        "analyst": ("analyst_user", "analyst@sentinelx.local", "AnalystPass!1234", "analyst"),
        "viewer": ("viewer_user", "viewer@sentinelx.local", "ViewerPass!1234", "viewer"),
    }
    passwords: Dict[str, str] = {}
    for key, (username, email, password, role) in users.items():
        auth.create_user(
            UserCreateRequest(username=username, email=email, password=password, role=role)
        )
        passwords[key] = password
    return passwords


def auth_headers(client: TestClient, username: str, password: str) -> Dict[str, str]:
    resp = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    token = resp.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}
