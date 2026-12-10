"""Repository for DetectionTestCase and DetectionTestRun persistence."""

from __future__ import annotations

from typing import List, Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.validation import DetectionTestCase, DetectionTestRun


class ValidationRepository:
    """Encapsulates persistence queries for detection validation test cases and runs."""

    def __init__(self, db: Session) -> None:
        self.db = db

    def get_case_by_test_id(self, test_id: str) -> Optional[DetectionTestCase]:
        stmt = select(DetectionTestCase).where(DetectionTestCase.test_id == test_id)
        return self.db.scalar(stmt)

    def list_cases(
        self,
        detection_id: Optional[str] = None,
        test_type: Optional[str] = None,
    ) -> List[DetectionTestCase]:
        stmt = select(DetectionTestCase)
        if detection_id:
            stmt = stmt.where(DetectionTestCase.detection_id == detection_id)
        if test_type:
            stmt = stmt.where(DetectionTestCase.test_type == test_type)
        stmt = stmt.order_by(DetectionTestCase.detection_id.asc(), DetectionTestCase.test_id.asc())
        return list(self.db.scalars(stmt).all())

    def create_case(self, case: DetectionTestCase) -> DetectionTestCase:
        self.db.add(case)
        self.db.commit()
        self.db.refresh(case)
        return case

    def create_run(self, run: DetectionTestRun) -> DetectionTestRun:
        self.db.add(run)
        self.db.commit()
        self.db.refresh(run)
        return run

    def get_run_by_run_id(self, run_id: str) -> Optional[DetectionTestRun]:
        stmt = select(DetectionTestRun).where(DetectionTestRun.run_id == run_id)
        return self.db.scalar(stmt)

    def list_runs(
        self,
        detection_id: Optional[str] = None,
        test_id: Optional[str] = None,
        status_filter: Optional[str] = None,
        limit: int = 100,
    ) -> List[DetectionTestRun]:
        stmt = select(DetectionTestRun)
        if detection_id:
            stmt = stmt.where(DetectionTestRun.detection_id == detection_id)
        if test_id:
            stmt = stmt.where(DetectionTestRun.test_id == test_id)
        if status_filter:
            stmt = stmt.where(DetectionTestRun.status == status_filter)
        stmt = stmt.order_by(
            DetectionTestRun.executed_at.desc(), DetectionTestRun.id.desc()
        ).limit(limit)
        return list(self.db.scalars(stmt).all())
