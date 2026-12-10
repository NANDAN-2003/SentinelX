"""Incident Management, Evidence, Notes, and Explainable Correlation ORM models."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import List, Optional

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class Incident(Base):
    """Security incident record created from Splunk alerts or analyst-selected events."""

    __tablename__ = "incidents"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    severity: Mapped[str] = mapped_column(String(20), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="new", index=True)
    source_alert: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    host: Mapped[str] = mapped_column(String(128), nullable=False, default="", index=True)
    user: Mapped[str] = mapped_column(String(128), nullable=False, default="", index=True)
    source_ip: Mapped[str] = mapped_column(String(64), nullable=False, default="", index=True)
    mitre_mappings_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    linked_detection_ids_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    linked_test_run_ids_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    resolution_details: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_by: Mapped[str] = mapped_column(String(64), nullable=False, default="system")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, index=True
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, onupdate=_utc_now
    )

    events: Mapped[List[IncidentEvent]] = relationship(
        "IncidentEvent", back_populates="incident", cascade="all, delete-orphan"
    )
    notes: Mapped[List[IncidentNote]] = relationship(
        "IncidentNote", back_populates="incident", cascade="all, delete-orphan"
    )
    evidence_items: Mapped[List[IncidentEvidence]] = relationship(
        "IncidentEvidence", back_populates="incident", cascade="all, delete-orphan"
    )


class IncidentEvent(Base):
    """Telemetry event attached to an incident with strict timestamp separation."""

    __tablename__ = "incident_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_pk: Mapped[int] = mapped_column(
        Integer, ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    event_source: Mapped[str] = mapped_column(String(128), nullable=False)
    host: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    user: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    source_ip: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    process: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    detection_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    severity: Mapped[str] = mapped_column(String(20), nullable=False, default="medium")
    evidence_reference: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    raw_event_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    telemetry_timestamp: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True, index=True
    )
    ingestion_timestamp: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    recorded_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, index=True
    )

    incident: Mapped[Incident] = relationship("Incident", back_populates="events")


class IncidentNote(Base):
    """Analyst note or investigation decision recorded on an incident."""

    __tablename__ = "incident_notes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_pk: Mapped[int] = mapped_column(
        Integer, ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    author_username: Mapped[str] = mapped_column(String(64), nullable=False)
    note_type: Mapped[str] = mapped_column(String(32), nullable=False, default="investigation")
    content: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utc_now)

    incident: Mapped[Incident] = relationship("Incident", back_populates="notes")


class IncidentEvidence(Base):
    """Evidence artifact reference attached to an incident."""

    __tablename__ = "incident_evidence"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_pk: Mapped[int] = mapped_column(
        Integer, ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    evidence_type: Mapped[str] = mapped_column(String(64), nullable=False)
    reference_value: Mapped[str] = mapped_column(Text, nullable=False)
    summary: Mapped[str] = mapped_column(Text, nullable=False, default="")
    is_simulated: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    added_by: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utc_now)

    incident: Mapped[Incident] = relationship("Incident", back_populates="evidence_items")


class CorrelationGroup(Base):
    """Persisted explainable correlation output grouping related incidents/events."""

    __tablename__ = "correlation_groups"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    correlation_id: Mapped[str] = mapped_column(
        String(64), unique=True, nullable=False, index=True
    )
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    matched_fields_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    matched_entities_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    rules_applied_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    incident_ids_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    time_window_minutes: Mapped[int] = mapped_column(Integer, nullable=False)
    confidence: Mapped[str] = mapped_column(String(20), nullable=False)
    explanation: Mapped[str] = mapped_column(Text, nullable=False)
    created_by: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, index=True
    )
