"""Security primitives: Argon2 password hashing, JWT tokens, and RBAC constants."""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional

import jwt
from pwdlib import PasswordHash

password_hasher = PasswordHash.recommended()

VALID_ROLES = ("admin", "detection_engineer", "analyst", "viewer")


def hash_password(plain_password: str) -> str:
    """Hash a plaintext password using Argon2."""
    return password_hasher.hash(plain_password)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify a plaintext password against its stored Argon2 hash."""
    return password_hasher.verify(plain_password, hashed_password)


def create_access_token(
    subject: str,
    role: str,
    secret_key: str,
    algorithm: str = "HS256",
    expires_minutes: int = 60,
) -> str:
    """Generate a signed JWT access token with a unique jti for revocation support."""
    now = datetime.now(timezone.utc)
    payload: Dict[str, Any] = {
        "sub": subject,
        "role": role,
        "jti": uuid.uuid4().hex,
        "iat": now,
        "exp": now + timedelta(minutes=expires_minutes),
    }
    return jwt.encode(payload, secret_key, algorithm=algorithm)


def token_expiry_from_claim(exp_claim: Any, fallback_minutes: int = 60) -> datetime:
    """Convert a JWT 'exp' claim (epoch seconds or datetime) into a UTC datetime."""
    if isinstance(exp_claim, (int, float)):
        return datetime.fromtimestamp(float(exp_claim), tz=timezone.utc)
    if isinstance(exp_claim, datetime):
        return (
            exp_claim.replace(tzinfo=timezone.utc)
            if exp_claim.tzinfo is None
            else exp_claim.astimezone(timezone.utc)
        )
    return datetime.now(timezone.utc) + timedelta(minutes=fallback_minutes)


def decode_access_token(
    token: str,
    secret_key: str,
    algorithm: str = "HS256",
) -> Optional[Dict[str, Any]]:
    """Validate and decode a JWT access token; return None if invalid or expired."""
    try:
        return jwt.decode(token, secret_key, algorithms=[algorithm])
    except jwt.PyJWTError:
        return None
