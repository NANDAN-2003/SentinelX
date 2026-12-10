"""Approval-gated Response Simulation ORM model."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class ResponseSimulation(Base):
    """Simulated containment/response action requiring explicit dual-control approval."""

    __tablename__ = "response_simulations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    action_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    incident_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("incidents.incident_id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    action_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    target_identifier: Mapped[str] = mapped_column(String(255), nullable=False)
    requesting_analyst: Mapped[str] = mapped_column(String(64), nullable=False)
    approval_status: Mapped[str] = mapped_column(
        String(24), nullable=False, default="pending_approval", index=True
    )
    approved_by: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    approval_notes: Mapped[str] = mapped_column(Text, nullable=False, default="")
    execution_status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="not_executed", index=True
    )
    is_simulated: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    simulated_outcome_message: Mapped[str] = mapped_column(Text, nullable=False, default="")
    audit_record_ref: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    requested_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, index=True
    )
    approved_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    executed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
