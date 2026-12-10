"""Detection and DetectionVersion data access repository."""

from __future__ import annotations

from typing import List, Optional

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.models.detection import Detection, DetectionVersion


class DetectionRepository:
    """Encapsulates persistence operations for detections and version snapshots."""

    def __init__(self, db: Session) -> None:
        self.db = db

    def get_by_detection_id(self, detection_id: str) -> Optional[Detection]:
        stmt = select(Detection).where(Detection.detection_id == detection_id)
        return self.db.scalar(stmt)

    def list_filtered(
        self,
        platform: Optional[str] = None,
        status: Optional[str] = None,
        severity: Optional[str] = None,
        search: Optional[str] = None,
    ) -> List[Detection]:
        stmt = select(Detection)
        if platform:
            stmt = stmt.where(Detection.platform.ilike(platform))
        if status:
            stmt = stmt.where(Detection.status == status)
        if severity:
            stmt = stmt.where(Detection.severity == severity)
        if search:
            pattern = f"%{search}%"
            stmt = stmt.where(
                or_(
                    Detection.detection_id.ilike(pattern),
                    Detection.name.ilike(pattern),
                    Detection.description.ilike(pattern),
                    Detection.mitre_technique.ilike(pattern),
                )
            )
        stmt = stmt.order_by(Detection.detection_id.asc())
        return list(self.db.scalars(stmt).all())

    def list_versions(self, detection_pk: int) -> List[DetectionVersion]:
        stmt = (
            select(DetectionVersion)
            .where(DetectionVersion.detection_pk == detection_pk)
            .order_by(DetectionVersion.version.desc())
        )
        return list(self.db.scalars(stmt).all())

    def create_with_version(self, detection: Detection, version_row: DetectionVersion) -> Detection:
        self.db.add(detection)
        self.db.flush()
        version_row.detection_pk = detection.id
        self.db.add(version_row)
        self.db.commit()
        self.db.refresh(detection)
        return detection

    def save_update_with_version(
        self, detection: Detection, version_row: DetectionVersion
    ) -> Detection:
        self.db.add(detection)
        self.db.add(version_row)
        self.db.commit()
        self.db.refresh(detection)
        return detection
