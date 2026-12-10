"""Authentication and user lifecycle service."""

from __future__ import annotations

from typing import Optional

from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.security import (
    VALID_ROLES,
    create_access_token,
    hash_password,
    verify_password,
)
from app.models.user import User
from app.repositories.user_repo import UserRepository
from app.schemas.auth import TokenResponse, UserCreateRequest
from app.services.audit_service import AuditService


class AuthService:
    """Handles login, token issuance, and user provisioning."""

    def __init__(self, db: Session, settings: Settings) -> None:
        self.repo = UserRepository(db)
        self.audit = AuditService(db)
        self.settings = settings

    def authenticate_and_issue_token(self, username: str, password: str) -> TokenResponse:
        user = self.repo.get_by_username(username)
        is_valid = (
            user is not None
            and user.is_active
            and verify_password(password, user.hashed_password)
        )
        if not is_valid or user is None:
            self.audit.record(
                actor_username=username,
                actor_role="anonymous",
                action="auth.login",
                resource_type="user",
                resource_id=username,
                outcome="failure",
                details={"reason": "invalid_credentials"},
            )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid username or password.",
            )

        token = create_access_token(
            subject=user.username,
            role=user.role,
            secret_key=self.settings.jwt_secret_key,
            algorithm=self.settings.jwt_algorithm,
            expires_minutes=self.settings.access_token_expire_minutes,
        )
        self.audit.record(
            actor_username=user.username,
            actor_role=user.role,
            action="auth.login",
            resource_type="user",
            resource_id=user.username,
            outcome="success",
        )
        return TokenResponse(
            access_token=token,
            expires_in_minutes=self.settings.access_token_expire_minutes,
        )

    def create_user(
        self,
        payload: UserCreateRequest,
        actor_username: str = "system",
        actor_role: str = "admin",
    ) -> User:
        if payload.role not in VALID_ROLES:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Invalid role '{payload.role}'.",
            )
        if self.repo.get_by_username(payload.username) is not None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Username '{payload.username}' already exists.",
            )
        if self.repo.get_by_email(payload.email) is not None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Email '{payload.email}' is already registered.",
            )

        user = User(
            username=payload.username,
            email=payload.email,
            hashed_password=hash_password(payload.password),
            role=payload.role,
            is_active=True,
        )
        created = self.repo.create(user)
        self.audit.record(
            actor_username=actor_username,
            actor_role=actor_role,
            action="user.create",
            resource_type="user",
            resource_id=created.username,
            details={"role": created.role},
        )
        return created

    def bootstrap_admin_if_configured(self) -> Optional[User]:
        """Provision initial admin only if DB has no users and env vars are explicitly set."""
        username = (self.settings.bootstrap_admin_username or "").strip()
        password = (self.settings.bootstrap_admin_password or "").strip()
        if not username or not password:
            return None
        if self.repo.count() > 0:
            return None
        email = (self.settings.bootstrap_admin_email or f"{username}@sentinelx.local").strip()
        if len(password) < 10:
            raise ValueError("BOOTSTRAP_ADMIN_PASSWORD must be at least 10 characters.")

        payload = UserCreateRequest(
            username=username,
            email=email,
            password=password,
            role="admin",
        )
        return self.create_user(payload, actor_username="bootstrap", actor_role="system")
