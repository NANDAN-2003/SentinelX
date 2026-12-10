"""Detection and DetectionVersion ORM models."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import List, Optional

from sqlalchemy import DateTime, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class Detection(Base):
    """Detection rule lifecycle record."""

    __tablename__ = "detections"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    detection_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    platform: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    category: Mapped[str] = mapped_column(String(100), nullable=False, default="Authentication")
    spl_query: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(String(20), nullable=False, default="medium", index=True)
    mitre_tactic: Mapped[str] = mapped_column(String(120), nullable=False, default="")
    mitre_technique: Mapped[str] = mapped_column(String(120), nullable=False, default="")
    author: Mapped[str] = mapped_column(String(120), nullable=False, default="SentinelX")
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="enabled", index=True)
    false_positive_considerations: Mapped[str] = mapped_column(Text, nullable=False, default="")
    required_telemetry: Mapped[str] = mapped_column(Text, nullable=False, default="")
    known_limitations: Mapped[str] = mapped_column(Text, nullable=False, default="")
    source_file: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utc_now)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, onupdate=_utc_now
    )

    versions: Mapped[List[DetectionVersion]] = relationship(
        "DetectionVersion",
        back_populates="detection",
        cascade="all, delete-orphan",
        order_by="DetectionVersion.version.desc()",
    )


class DetectionVersion(Base):
    """Immutable snapshot of a detection version."""

    __tablename__ = "detection_versions"
    __table_args__ = (UniqueConstraint("detection_pk", "version", name="uq_detection_version"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    detection_pk: Mapped[int] = mapped_column(
        Integer, ForeignKey("detections.id", ondelete="CASCADE"), nullable=False, index=True
    )
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    spl_query: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(String(20), nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False)
    change_summary: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    changed_by: Mapped[str] = mapped_column(String(64), nullable=False, default="system")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utc_now)

    detection: Mapped[Detection] = relationship("Detection", back_populates="versions")
