"""Authentication, RBAC, and audit redaction tests."""

from __future__ import annotations

from typing import Dict

from fastapi.testclient import TestClient

from app.core.logging import redact_dict
from tests.conftest import auth_headers


def test_unauthenticated_access_is_rejected(client: TestClient) -> None:
    assert client.get("/api/v1/detections").status_code == 401
    assert client.get("/api/v1/auth/me").status_code == 401
    assert client.get("/api/v1/audit-logs").status_code == 401


def test_login_success_and_invalid_password(
    client: TestClient, seeded_users: Dict[str, str]
) -> None:
    bad = client.post(
        "/api/v1/auth/login",
        json={"username": "admin_user", "password": "WrongPassword!999"},
    )
    assert bad.status_code == 401

    headers = auth_headers(client, "admin_user", seeded_users["admin"])
    me = client.get("/api/v1/auth/me", headers=headers)
    assert me.status_code == 200
    assert me.json()["username"] == "admin_user"
    assert me.json()["role"] == "admin"
    assert "hashed_password" not in me.json()


def test_rbac_enforcement_for_user_creation_and_audit_logs(
    client: TestClient, seeded_users: Dict[str, str]
) -> None:
    viewer_headers = auth_headers(client, "viewer_user", seeded_users["viewer"])
    analyst_headers = auth_headers(client, "analyst_user", seeded_users["analyst"])
    admin_headers = auth_headers(client, "admin_user", seeded_users["admin"])

    # Viewer cannot view audit logs or create users
    assert client.get("/api/v1/audit-logs", headers=viewer_headers).status_code == 403

    new_user = {
        "username": "new_soc_user",
        "email": "newsoc@sentinelx.local",
        "password": "StrongPassword!123",
        "role": "analyst",
    }
    resp_forbidden = client.post("/api/v1/auth/users", json=new_user, headers=analyst_headers)
    assert resp_forbidden.status_code == 403

    created = client.post("/api/v1/auth/users", json=new_user, headers=admin_headers)
    assert created.status_code == 201
    assert created.json()["username"] == "new_soc_user"

    # Analyst can inspect audit logs
    logs = client.get("/api/v1/audit-logs", headers=analyst_headers)
    assert logs.status_code == 200
    assert len(logs.json()) >= 2


def test_secret_redaction_strips_sensitive_fields() -> None:
    sanitized = redact_dict(
        {
            "username": "alice",
            "password": "my-secret-password",
            "nested": {"splunk_token": "tok-12345", "index": "main"},
        }
    )
    assert sanitized["username"] == "alice"
    assert sanitized["password"] == "[REDACTED]"
    assert sanitized["nested"]["splunk_token"] == "[REDACTED]"
    assert sanitized["nested"]["index"] == "main"


def test_logout_revokes_token_via_jti_blocklist(
    client: TestClient, seeded_users: Dict[str, str]
) -> None:
    first_headers = auth_headers(client, "analyst_user", seeded_users["analyst"])
    assert client.get("/api/v1/auth/me", headers=first_headers).status_code == 200

    logout_resp = client.post("/api/v1/auth/logout", headers=first_headers)
    assert logout_resp.status_code == 200
    assert logout_resp.json()["revoked"] is True

    # Revoked token is immediately rejected before expiry
    assert client.get("/api/v1/auth/me", headers=first_headers).status_code == 401
    assert client.post("/api/v1/auth/logout", headers=first_headers).status_code == 401

    # New login gets a fresh jti and succeeds
    second_headers = auth_headers(client, "analyst_user", seeded_users["analyst"])
    assert client.get("/api/v1/auth/me", headers=second_headers).status_code == 200

    logs = client.get(
        "/api/v1/audit-logs", params={"action": "auth.logout"}, headers=second_headers
    )
    assert logs.status_code == 200
    assert len(logs.json()) >= 1
