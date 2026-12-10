"""Repository for ResponseSimulation persistence."""

from __future__ import annotations

from typing import List, Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.response_sim import ResponseSimulation


class ResponseRepository:
    """Encapsulates persistence queries for simulated response actions."""

    def __init__(self, db: Session) -> None:
        self.db = db

    def get_by_action_id(self, action_id: str) -> Optional[ResponseSimulation]:
        stmt = select(ResponseSimulation).where(ResponseSimulation.action_id == action_id)
        return self.db.scalar(stmt)

    def list_actions(
        self,
        incident_id: Optional[str] = None,
        approval_status: Optional[str] = None,
        limit: int = 100,
    ) -> List[ResponseSimulation]:
        stmt = select(ResponseSimulation)
        if incident_id:
            stmt = stmt.where(ResponseSimulation.incident_id == incident_id)
        if approval_status:
            stmt = stmt.where(ResponseSimulation.approval_status == approval_status)
        stmt = stmt.order_by(
            ResponseSimulation.requested_at.desc(), ResponseSimulation.id.desc()
        ).limit(limit)
        return list(self.db.scalars(stmt).all())

    def create(self, action: ResponseSimulation) -> ResponseSimulation:
        self.db.add(action)
        self.db.commit()
        self.db.refresh(action)
        return action

    def save(self, action: ResponseSimulation) -> ResponseSimulation:
        self.db.add(action)
        self.db.commit()
        self.db.refresh(action)
        return action
