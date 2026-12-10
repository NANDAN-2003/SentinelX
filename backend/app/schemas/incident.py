"""Pydantic schemas for Incidents, Timeline, Evidence, Notes, and Correlation."""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, Field

IncidentStatusType = Literal["new", "investigating", "contained", "resolved", "closed"]
SeverityType = Literal["low", "medium", "high", "critical"]
NoteType = Literal["investigation", "decision", "resolution", "system"]
EvidenceType = Literal[
    "splunk_event",
    "splunk_sid",
    "hash",
    "log_excerpt",
    "validation_run",
    "artifact_ref",
]
CorrelationField = Literal["host", "user", "source_ip", "process", "detection_id"]


class IncidentEventCreate(BaseModel):
    event_source: str = Field(..., min_length=2, max_length=128)
    host: str = Field(default="", max_length=128)
    user: str = Field(default="", max_length=128)
    source_ip: str = Field(default="", max_length=64)
    process: str = Field(default="", max_length=255)
    detection_id: Optional[str] = Field(default=None, max_length=64)
    severity: SeverityType = "medium"
    evidence_reference: str = Field(default="", max_length=255)
    raw_event: Dict[str, Any] = Field(default_factory=dict)
    telemetry_timestamp: Optional[datetime] = None
    ingestion_timestamp: Optional[datetime] = None


class IncidentEventResponse(BaseModel):
    id: int
    event_source: str
    host: str
    user: str
    source_ip: str
    process: str
    detection_id: Optional[str]
    severity: str
    evidence_reference: str
    raw_event: Dict[str, Any]
    telemetry_timestamp: Optional[datetime]
    ingestion_timestamp: Optional[datetime]
    recorded_at: datetime

    @classmethod
    def from_orm_row(cls, row: Any) -> "IncidentEventResponse":
        return cls(
            id=row.id,
            event_source=row.event_source,
            host=row.host,
            user=row.user,
            source_ip=row.source_ip,
            process=row.process,
            detection_id=row.detection_id,
            severity=row.severity,
            evidence_reference=row.evidence_reference,
            raw_event=json.loads(row.raw_event_json or "{}"),
            telemetry_timestamp=row.telemetry_timestamp,
            ingestion_timestamp=row.ingestion_timestamp,
            recorded_at=row.recorded_at,
        )


class IncidentNoteCreate(BaseModel):
    note_type: NoteType = "investigation"
    content: str = Field(..., min_length=2, max_length=4000)


class IncidentNoteResponse(BaseModel):
    id: int
    author_username: str
    note_type: str
    content: str
    created_at: datetime

    model_config = {"from_attributes": True}


class IncidentEvidenceCreate(BaseModel):
    title: str = Field(..., min_length=2, max_length=200)
    evidence_type: EvidenceType
    reference_value: str = Field(..., min_length=1, max_length=4000)
    summary: str = Field(default="", max_length=2000)
    is_simulated: bool = False


class IncidentEvidenceResponse(BaseModel):
    id: int
    title: str
    evidence_type: str
    reference_value: str
    summary: str
    is_simulated: bool
    added_by: str
    created_at: datetime

    model_config = {"from_attributes": True}


class IncidentCreate(BaseModel):
    title: str = Field(..., min_length=3, max_length=255)
    severity: SeverityType = "medium"
    source_alert: str = Field(default="", max_length=255)
    host: str = Field(default="", max_length=128)
    user: str = Field(default="", max_length=128)
    source_ip: str = Field(default="", max_length=64)
    mitre_mappings: List[str] = Field(default_factory=list)
    linked_detection_ids: List[str] = Field(default_factory=list)
    linked_test_run_ids: List[str] = Field(default_factory=list)
    events: List[IncidentEventCreate] = Field(default_factory=list)


class IncidentFromSplunkAlertRequest(BaseModel):
    alert_name: str = Field(..., min_length=2, max_length=255)
    detection_id: Optional[str] = Field(default=None, max_length=64)
    severity: SeverityType = "high"
    host: str = Field(default="", max_length=128)
    user: str = Field(default="", max_length=128)
    source_ip: str = Field(default="", max_length=64)
    splunk_sid: Optional[str] = Field(default=None, max_length=128)
    triggered_time: Optional[datetime] = None
    sample_events: List[Dict[str, Any]] = Field(default_factory=list)


class IncidentStatusUpdate(BaseModel):
    status: IncidentStatusType
    resolution_details: Optional[str] = Field(default=None, max_length=4000)
    decision_note: Optional[str] = Field(default=None, max_length=2000)


class IncidentLinksUpdate(BaseModel):
    detection_ids: List[str] = Field(default_factory=list)
    test_run_ids: List[str] = Field(default_factory=list)
    mitre_mappings: List[str] = Field(default_factory=list)


class IncidentResponse(BaseModel):
    id: int
    incident_id: str
    title: str
    severity: str
    status: str
    source_alert: str
    host: str
    user: str
    source_ip: str
    mitre_mappings: List[str]
    linked_detection_ids: List[str]
    linked_test_run_ids: List[str]
    resolution_details: str
    created_by: str
    created_at: datetime
    updated_at: datetime

    @classmethod
    def from_orm_row(cls, row: Any) -> "IncidentResponse":
        return cls(
            id=row.id,
            incident_id=row.incident_id,
            title=row.title,
            severity=row.severity,
            status=row.status,
            source_alert=row.source_alert,
            host=row.host,
            user=row.user,
            source_ip=row.source_ip,
            mitre_mappings=json.loads(row.mitre_mappings_json or "[]"),
            linked_detection_ids=json.loads(row.linked_detection_ids_json or "[]"),
            linked_test_run_ids=json.loads(row.linked_test_run_ids_json or "[]"),
            resolution_details=row.resolution_details,
            created_by=row.created_by,
            created_at=row.created_at,
            updated_at=row.updated_at,
        )


class IncidentDetailResponse(IncidentResponse):
    events: List[IncidentEventResponse] = Field(default_factory=list)
    notes: List[IncidentNoteResponse] = Field(default_factory=list)
    evidence_items: List[IncidentEvidenceResponse] = Field(default_factory=list)


class TimelineEntry(BaseModel):
    entry_type: Literal["telemetry_event", "incident_created", "note", "evidence"]
    sort_timestamp: datetime
    timestamp_source: Literal["telemetry", "ingestion", "incident"]
    telemetry_timestamp: Optional[datetime] = None
    ingestion_timestamp: Optional[datetime] = None
    incident_timestamp: datetime
    event_source: str
    host: str = ""
    user: str = ""
    process: str = ""
    detection_id: Optional[str] = None
    severity: str = ""
    evidence_reference: str = ""
    summary: str


class CorrelationRunRequest(BaseModel):
    fields: List[CorrelationField] = Field(
        default_factory=lambda: ["host", "user", "source_ip", "detection_id"]
    )
    time_window_minutes: int = Field(default=60, ge=1, le=10080)
    min_shared_fields: int = Field(default=2, ge=1, le=5)
    allow_ip_only_correlation: bool = False


class CorrelationGroupResponse(BaseModel):
    correlation_id: str
    title: str
    matched_fields: List[str]
    matched_entities: Dict[str, Any]
    rules_applied: List[str]
    incident_ids: List[str]
    time_window_minutes: int
    confidence: str
    explanation: str
    created_by: str
    created_at: datetime

    @classmethod
    def from_orm_row(cls, row: Any) -> "CorrelationGroupResponse":
        return cls(
            correlation_id=row.correlation_id,
            title=row.title,
            matched_fields=json.loads(row.matched_fields_json or "[]"),
            matched_entities=json.loads(row.matched_entities_json or "{}"),
            rules_applied=json.loads(row.rules_applied_json or "[]"),
            incident_ids=json.loads(row.incident_ids_json or "[]"),
            time_window_minutes=row.time_window_minutes,
            confidence=row.confidence,
            explanation=row.explanation,
            created_by=row.created_by,
            created_at=row.created_at,
        )
