"""Authentication and user management endpoints."""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter, Depends, Request, status
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.deps import get_current_token_payload, get_current_user, require_roles
from app.core.rate_limit import client_rate_limit_key, login_rate_limiter
from app.db.session import get_db
from app.models.user import User
from app.schemas.auth import (
    LoginRequest,
    LogoutResponse,
    TokenResponse,
    UserCreateRequest,
    UserResponse,
)
from app.services.auth_service import AuthService

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post("/login", response_model=TokenResponse)
def login(
    request: Request,
    payload: LoginRequest,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> TokenResponse:
    """Authenticate local user credentials and return a bearer JWT."""
    login_rate_limiter.check(
        key=client_rate_limit_key(request, scope="login"),
        max_requests=settings.rate_limit_login_max_attempts,
        window_seconds=settings.rate_limit_login_window_seconds,
        detail="Too many authentication attempts. Please retry later.",
    )
    return AuthService(db, settings).authenticate_and_issue_token(
        username=payload.username,
        password=payload.password,
    )


@router.post("/logout", response_model=LogoutResponse)
def logout(
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    current_user: User = Depends(get_current_user),
    payload: Dict[str, Any] = Depends(get_current_token_payload),
) -> LogoutResponse:
    """Revoke the caller's current bearer JWT so it cannot be reused before expiry."""
    return AuthService(db, settings).logout_token(
        jti=str(payload["jti"]),
        exp_claim=payload.get("exp"),
        user=current_user,
    )


@router.get("/me", response_model=UserResponse)
def get_me(current_user: User = Depends(get_current_user)) -> User:
    """Return the profile of the authenticated user."""
    return current_user


@router.post("/users", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
def create_user(
    payload: UserCreateRequest,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    current_user: User = Depends(require_roles("admin")),
) -> User:
    """Create a new local user (admin role required)."""
    return AuthService(db, settings).create_user(
        payload,
        actor_username=current_user.username,
        actor_role=current_user.role,
    )
