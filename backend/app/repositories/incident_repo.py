"""Repository for Incidents, Events, Notes, Evidence, and CorrelationGroups."""

from __future__ import annotations

from typing import List, Optional

from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.models.incident import (
    CorrelationGroup,
    Incident,
    IncidentEvent,
    IncidentEvidence,
    IncidentNote,
)


class IncidentRepository:
    """Encapsulates persistence queries for incidents and correlation records."""

    def __init__(self, db: Session) -> None:
        self.db = db

    def get_by_incident_id(self, incident_id: str) -> Optional[Incident]:
        stmt = (
            select(Incident)
            .where(Incident.incident_id == incident_id)
            .execution_options(populate_existing=True)
            .options(
                selectinload(Incident.events),
                selectinload(Incident.notes),
                selectinload(Incident.evidence_items),
            )
        )
        return self.db.scalar(stmt)

    def list_incidents(
        self,
        status_filter: Optional[str] = None,
        severity: Optional[str] = None,
        host: Optional[str] = None,
        user: Optional[str] = None,
        limit: int = 100,
    ) -> List[Incident]:
        stmt = select(Incident)
        if status_filter:
            stmt = stmt.where(Incident.status == status_filter)
        if severity:
            stmt = stmt.where(Incident.severity == severity)
        if host:
            stmt = stmt.where(Incident.host.ilike(f"%{host}%"))
        if user:
            stmt = stmt.where(Incident.user.ilike(f"%{user}%"))
        stmt = stmt.order_by(Incident.created_at.desc(), Incident.id.desc()).limit(limit)
        return list(self.db.scalars(stmt).all())

    def list_all_with_events(self) -> List[Incident]:
        stmt = (
            select(Incident)
            .options(selectinload(Incident.events))
            .order_by(Incident.created_at.asc())
        )
        return list(self.db.scalars(stmt).all())

    def create_incident(self, incident: Incident) -> Incident:
        self.db.add(incident)
        self.db.commit()
        return self.get_by_incident_id(incident.incident_id) or incident

    def save_incident(self, incident: Incident) -> Incident:
        self.db.add(incident)
        self.db.commit()
        return self.get_by_incident_id(incident.incident_id) or incident

    def add_event(self, event: IncidentEvent) -> IncidentEvent:
        self.db.add(event)
        self.db.commit()
        self.db.refresh(event)
        return event

    def add_note(self, note: IncidentNote) -> IncidentNote:
        self.db.add(note)
        self.db.commit()
        self.db.refresh(note)
        return note

    def add_evidence(self, evidence: IncidentEvidence) -> IncidentEvidence:
        self.db.add(evidence)
        self.db.commit()
        self.db.refresh(evidence)
        return evidence

    def create_correlation_group(self, group: CorrelationGroup) -> CorrelationGroup:
        self.db.add(group)
        self.db.commit()
        self.db.refresh(group)
        return group

    def list_correlation_groups(self, limit: int = 100) -> List[CorrelationGroup]:
        stmt = (
            select(CorrelationGroup)
            .order_by(CorrelationGroup.created_at.desc(), CorrelationGroup.id.desc())
            .limit(limit)
        )
        return list(self.db.scalars(stmt).all())
