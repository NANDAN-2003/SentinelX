"""Audit log schemas."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel


class AuditLogResponse(BaseModel):
    id: int
    actor_username: str
    actor_role: str
    action: str
    resource_type: str
    resource_id: str
    outcome: str
    details_json: str
    created_at: datetime

    model_config = {"from_attributes": True}
