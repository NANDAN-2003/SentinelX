"""Audit log query endpoints."""

from __future__ import annotations

from typing import List, Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.core.deps import require_roles
from app.db.session import get_db
from app.models.audit import AuditLog
from app.models.user import User
from app.schemas.audit import AuditLogResponse
from app.services.audit_service import AuditService

router = APIRouter(prefix="/audit-logs", tags=["audit"])


@router.get("", response_model=List[AuditLogResponse])
def list_audit_logs(
    limit: int = Query(default=100, ge=1, le=500),
    action: Optional[str] = Query(default=None),
    actor: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
    _user: User = Depends(require_roles("admin", "detection_engineer", "analyst")),
) -> List[AuditLog]:
    """List recent audit log entries."""
    return AuditService(db).list_recent(limit=limit, action=action, actor=actor)
