"""MITRE ATT&CK mapping data access repository."""

from __future__ import annotations

from typing import List, Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.mitre import MitreMapping


class MitreRepository:
    """Encapsulates persistence queries for MITRE mappings."""

    def __init__(self, db: Session) -> None:
        self.db = db

    def list_all(self, platform: Optional[str] = None) -> List[MitreMapping]:
        stmt = select(MitreMapping)
        if platform:
            stmt = stmt.where(MitreMapping.platform.ilike(platform))
        stmt = stmt.order_by(MitreMapping.tactic_id.asc(), MitreMapping.technique_id.asc())
        return list(self.db.scalars(stmt).all())

    def upsert_mapping(self, mapping: MitreMapping) -> MitreMapping:
        stmt = select(MitreMapping).where(
            MitreMapping.detection_id == mapping.detection_id,
            MitreMapping.tactic_id == mapping.tactic_id,
            MitreMapping.technique_id == mapping.technique_id,
            MitreMapping.sub_technique_id == mapping.sub_technique_id,
        )
        existing = self.db.scalar(stmt)
        if existing:
            existing.detection_name = mapping.detection_name
            existing.platform = mapping.platform
            existing.tactic_name = mapping.tactic_name
            existing.technique_name = mapping.technique_name
            existing.sub_technique_name = mapping.sub_technique_name
            self.db.commit()
            self.db.refresh(existing)
            return existing

        self.db.add(mapping)
        self.db.commit()
        self.db.refresh(mapping)
        return mapping
