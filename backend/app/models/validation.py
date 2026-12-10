"""Detection validation test case and test run ORM models."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import List, Optional

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class DetectionTestCase(Base):
    """Structured validation test definition linked to a detection rule."""

    __tablename__ = "detection_test_cases"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    test_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    detection_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("detections.detection_id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    test_type: Mapped[str] = mapped_column(String(24), nullable=False, index=True)
    scenario_description: Mapped[str] = mapped_column(Text, nullable=False)
    prerequisites: Mapped[str] = mapped_column(Text, nullable=False, default="")
    prerequisite_spl: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    min_prerequisite_events: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    expected_behavior: Mapped[str] = mapped_column(Text, nullable=False)
    expected_alert_outcome: Mapped[str] = mapped_column(String(24), nullable=False)
    min_matches: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    max_matches: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    expected_severity: Mapped[Optional[str]] = mapped_column(String(20), nullable=True)
    expected_fields_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    earliest_time: Mapped[str] = mapped_column(String(64), nullable=False, default="-15m")
    latest_time: Mapped[str] = mapped_column(String(64), nullable=False, default="now")
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_by: Mapped[str] = mapped_column(String(64), nullable=False, default="system")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utc_now)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, onupdate=_utc_now
    )

    runs: Mapped[List[DetectionTestRun]] = relationship(
        "DetectionTestRun",
        back_populates="test_case",
        cascade="all, delete-orphan",
        order_by="DetectionTestRun.executed_at.desc()",
    )


class DetectionTestRun(Base):
    """Execution record for a detection validation test case."""

    __tablename__ = "detection_test_runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    run_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    test_case_pk: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("detection_test_cases.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    test_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    detection_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    detection_version: Mapped[int] = mapped_column(Integer, nullable=False)
    test_type: Mapped[str] = mapped_column(String(24), nullable=False)
    expected_alert_outcome: Mapped[str] = mapped_column(String(24), nullable=False)
    observed_alert_outcome: Mapped[str] = mapped_column(String(24), nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False, index=True)
    actual_behavior: Mapped[str] = mapped_column(Text, nullable=False, default="")
    failure_reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    evidence_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    matched_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    duration_ms: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    detection_latency_seconds: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    splunk_sid: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    executed_by: Mapped[str] = mapped_column(String(64), nullable=False, default="system")
    executed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, index=True
    )

    test_case: Mapped[DetectionTestCase] = relationship("DetectionTestCase", back_populates="runs")
