"""MITRE ATT&CK mapping ORM model."""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import DateTime, Integer, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class MitreMapping(Base):
    """Canonical MITRE ATT&CK mapping row linked by detection_id."""

    __tablename__ = "mitre_mappings"
    __table_args__ = (
        UniqueConstraint(
            "detection_id",
            "tactic_id",
            "technique_id",
            "sub_technique_id",
            name="uq_mitre_detection_technique",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    detection_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    detection_name: Mapped[str] = mapped_column(String(200), nullable=False)
    platform: Mapped[str] = mapped_column(String(64), nullable=False)
    tactic_id: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    tactic_name: Mapped[str] = mapped_column(String(120), nullable=False)
    technique_id: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    technique_name: Mapped[str] = mapped_column(String(160), nullable=False)
    sub_technique_id: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    sub_technique_name: Mapped[str] = mapped_column(String(160), nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utc_now)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, onupdate=_utc_now
    )
