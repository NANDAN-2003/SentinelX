"""Controlled security simulation scenarios and execution run ORM models."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import List, Optional

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class SimulationScenario(Base):
    """Pre-approved, benign security simulation scenario definition."""

    __tablename__ = "simulation_scenarios"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scenario_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    category: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    platform: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    safety_notes: Mapped[str] = mapped_column(Text, nullable=False)
    harmless_command_preview: Mapped[str] = mapped_column(Text, nullable=False, default="")
    mitre_technique: Mapped[str] = mapped_column(String(120), nullable=False, default="")
    linked_detection_id: Mapped[Optional[str]] = mapped_column(
        String(64),
        ForeignKey("detections.detection_id", ondelete="SET NULL"),
        nullable=True,
    )
    linked_test_id: Mapped[Optional[str]] = mapped_column(
        String(64),
        ForeignKey("detection_test_cases.test_id", ondelete="SET NULL"),
        nullable=True,
    )
    event_template_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    default_event_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    requires_external_confirmation: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True
    )
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utc_now)

    runs: Mapped[List[SimulationRun]] = relationship(
        "SimulationRun",
        back_populates="scenario",
        cascade="all, delete-orphan",
        order_by="SimulationRun.executed_at.desc()",
    )


class SimulationRun(Base):
    """Auditable record of a controlled simulation execution."""

    __tablename__ = "simulation_runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    run_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    scenario_pk: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("simulation_scenarios.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    scenario_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    execution_mode: Mapped[str] = mapped_column(String(32), nullable=False)
    target_environment: Mapped[str] = mapped_column(String(128), nullable=False)
    is_simulated: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    confirmation_acknowledged: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    external_target_confirmed: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    event_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    status: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    generated_events_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    linked_detection_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    linked_test_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    linked_validation_run_id: Mapped[Optional[str]] = mapped_column(
        String(64),
        ForeignKey("detection_test_runs.run_id", ondelete="SET NULL"),
        nullable=True,
    )
    notes: Mapped[str] = mapped_column(Text, nullable=False, default="")
    executed_by: Mapped[str] = mapped_column(String(64), nullable=False)
    executed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, index=True
    )

    scenario: Mapped[SimulationScenario] = relationship("SimulationScenario", back_populates="runs")
