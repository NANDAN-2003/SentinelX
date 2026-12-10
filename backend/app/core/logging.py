"""Logging configuration with secret redaction helpers."""

from __future__ import annotations

import logging
from typing import Any, Dict

SENSITIVE_KEYS = frozenset(
    {
        "password",
        "hashed_password",
        "token",
        "access_token",
        "secret",
        "jwt_secret_key",
        "splunk_token",
        "splunk_password",
        "splunk_hec_token",
        "authorization",
    }
)


def redact_dict(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Return a shallow-redacted copy of a dictionary for safe logging/auditing."""
    sanitized: Dict[str, Any] = {}
    for key, value in payload.items():
        if key.lower() in SENSITIVE_KEYS:
            sanitized[key] = "[REDACTED]"
        elif isinstance(value, dict):
            sanitized[key] = redact_dict(value)
        else:
            sanitized[key] = value
    return sanitized


def configure_logging(level: str = "INFO") -> None:
    """Configure root structured-style console logging."""
    logging.basicConfig(
        level=getattr(logging, level.upper(), logging.INFO),
        format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
    )
