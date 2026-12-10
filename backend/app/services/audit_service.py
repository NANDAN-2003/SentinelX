"""Audit trail service."""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from app.core.logging import redact_dict
from app.models.audit import AuditLog
from app.repositories.audit_repo import AuditRepository


class AuditService:
    """Records and retrieves sanitized security audit events."""

    def __init__(self, db: Session) -> None:
        self.repo = AuditRepository(db)

    def record(
        self,
        actor_username: str,
        actor_role: str,
        action: str,
        resource_type: str,
        resource_id: str = "",
        outcome: str = "success",
        details: Optional[Dict[str, Any]] = None,
    ) -> AuditLog:
        safe_details = redact_dict(details or {})
        entry = AuditLog(
            actor_username=actor_username,
            actor_role=actor_role,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            outcome=outcome,
            details_json=json.dumps(safe_details, default=str),
        )
        return self.repo.append(entry)

    def list_recent(
        self,
        limit: int = 100,
        action: Optional[str] = None,
        actor: Optional[str] = None,
    ) -> List[AuditLog]:
        bounded_limit = max(1, min(limit, 500))
        return self.repo.list_recent(limit=bounded_limit, action=action, actor=actor)
