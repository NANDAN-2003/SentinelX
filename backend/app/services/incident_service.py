"""Incident Management and Chronological Timeline service."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from typing import Any, List, Optional

from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from app.models.incident import (
    Incident,
    IncidentEvent,
    IncidentEvidence,
    IncidentNote,
)
from app.repositories.detection_repo import DetectionRepository
from app.repositories.incident_repo import IncidentRepository
from app.repositories.mitre_repo import MitreRepository
from app.repositories.validation_repo import ValidationRepository
from app.schemas.incident import (
    IncidentCreate,
    IncidentEventCreate,
    IncidentEvidenceCreate,
    IncidentFromSplunkAlertRequest,
    IncidentLinksUpdate,
    IncidentNoteCreate,
    IncidentStatusUpdate,
    TimelineEntry,
)
from app.services.audit_service import AuditService


def _ensure_utc(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _parse_optional_timestamp(raw: Any) -> Optional[datetime]:
    if raw is None:
        return None
    if isinstance(raw, (int, float)):
        return datetime.fromtimestamp(float(raw), tz=timezone.utc)
    if isinstance(raw, str):
        cleaned = raw.strip()
        if not cleaned:
            return None
        try:
            return datetime.fromtimestamp(float(cleaned), tz=timezone.utc)
        except ValueError:
            pass
        if cleaned.endswith("Z"):
            cleaned = cleaned[:-1] + "+00:00"
        try:
            return _ensure_utc(datetime.fromisoformat(cleaned))
        except ValueError:
            return None
    return None


class IncidentService:
    """Manages security incidents, evidence, notes, links, and chronological timelines."""

    def __init__(self, db: Session) -> None:
        self.db = db
        self.repo = IncidentRepository(db)
        self.detection_repo = DetectionRepository(db)
        self.mitre_repo = MitreRepository(db)
        self.validation_repo = ValidationRepository(db)
        self.audit = AuditService(db)

    def get_incident(self, incident_id: str) -> Incident:
        incident = self.repo.get_by_incident_id(incident_id)
        if incident is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Incident '{incident_id}' not found.",
            )
        return incident

    def list_incidents(
        self,
        status_filter: Optional[str] = None,
        severity: Optional[str] = None,
        host: Optional[str] = None,
        user: Optional[str] = None,
        limit: int = 100,
    ) -> List[Incident]:
        return self.repo.list_incidents(
            status_filter=status_filter,
            severity=severity,
            host=host,
            user=user,
            limit=limit,
        )

    def create_incident(
        self,
        payload: IncidentCreate,
        actor_username: str,
        actor_role: str,
    ) -> Incident:
        inc_id = f"INC-{uuid.uuid4().hex[:10].upper()}"
        incident = Incident(
            incident_id=inc_id,
            title=payload.title,
            severity=payload.severity,
            status="new",
            source_alert=payload.source_alert,
            host=payload.host,
            user=payload.user,
            source_ip=payload.source_ip,
            mitre_mappings_json=json.dumps(sorted(set(payload.mitre_mappings))),
            linked_detection_ids_json=json.dumps(sorted(set(payload.linked_detection_ids))),
            linked_test_run_ids_json=json.dumps(sorted(set(payload.linked_test_run_ids))),
            created_by=actor_username,
        )
        for ev in payload.events:
            incident.events.append(
                IncidentEvent(
                    event_source=ev.event_source,
                    host=ev.host or payload.host,
                    user=ev.user or payload.user,
                    source_ip=ev.source_ip or payload.source_ip,
                    process=ev.process,
                    detection_id=ev.detection_id,
                    severity=ev.severity,
                    evidence_reference=ev.evidence_reference,
                    raw_event_json=json.dumps(ev.raw_event, default=str),
                    telemetry_timestamp=_ensure_utc(ev.telemetry_timestamp),
                    ingestion_timestamp=_ensure_utc(ev.ingestion_timestamp),
                )
            )
        incident.notes.append(
            IncidentNote(
                author_username=actor_username,
                note_type="system",
                content=f"Incident created by {actor_username}.",
            )
        )
        saved = self.repo.create_incident(incident)
        self.audit.record(
            actor_username=actor_username,
            actor_role=actor_role,
            action="incident.create",
            resource_type="incident",
            resource_id=saved.incident_id,
            details={"severity": saved.severity, "event_count": len(saved.events)},
        )
        return saved

    def create_from_splunk_alert(
        self,
        payload: IncidentFromSplunkAlertRequest,
        actor_username: str,
        actor_role: str,
    ) -> Incident:
        """Create an incident from a Splunk fired alert and optional raw sample events."""
        mitre_refs: List[str] = []
        linked_det_ids: List[str] = []
        if payload.detection_id:
            if self.detection_repo.get_by_detection_id(payload.detection_id) is not None:
                linked_det_ids.append(payload.detection_id)
            for m in self.mitre_repo.list_all():
                if m.detection_id == payload.detection_id:
                    ref = f"{m.technique_id} - {m.technique_name}"
                    if ref not in mitre_refs:
                        mitre_refs.append(ref)

        events: List[IncidentEventCreate] = []
        for idx, raw in enumerate(payload.sample_events):
            tel_ts = _parse_optional_timestamp(raw.get("_time"))
            ing_ts = _parse_optional_timestamp(raw.get("_indextime"))
            events.append(
                IncidentEventCreate(
                    event_source=str(raw.get("source") or "Splunk:Alert"),
                    host=str(raw.get("host") or payload.host),
                    user=str(raw.get("target_user") or raw.get("user") or payload.user),
                    source_ip=str(raw.get("source_ip") or raw.get("src_ip") or payload.source_ip),
                    process=str(raw.get("process") or raw.get("Image") or ""),
                    detection_id=payload.detection_id,
                    severity=payload.severity,
                    evidence_reference=payload.splunk_sid or f"alert-sample-{idx + 1}",
                    raw_event=raw,
                    telemetry_timestamp=tel_ts,
                    ingestion_timestamp=ing_ts,
                )
            )

        create_req = IncidentCreate(
            title=f"Alert: {payload.alert_name}",
            severity=payload.severity,
            source_alert=payload.alert_name,
            host=payload.host,
            user=payload.user,
            source_ip=payload.source_ip,
            mitre_mappings=mitre_refs,
            linked_detection_ids=linked_det_ids,
            events=events,
        )
        incident = self.create_incident(
            create_req, actor_username=actor_username, actor_role=actor_role
        )

        if payload.splunk_sid:
            self.add_evidence(
                incident.incident_id,
                IncidentEvidenceCreate(
                    title="Splunk Search Job SID",
                    evidence_type="splunk_sid",
                    reference_value=payload.splunk_sid,
                    summary=f"Source Splunk alert '{payload.alert_name}'",
                    is_simulated=False,
                ),
                actor_username=actor_username,
                actor_role=actor_role,
            )
            return self.get_incident(incident.incident_id)
        return incident

    def update_status(
        self,
        incident_id: str,
        payload: IncidentStatusUpdate,
        actor_username: str,
        actor_role: str,
    ) -> Incident:
        incident = self.get_incident(incident_id)
        old_status = incident.status
        incident.status = payload.status
        if payload.resolution_details is not None:
            incident.resolution_details = payload.resolution_details

        note_text = f"Status changed from '{old_status}' to '{payload.status}'."
        if payload.decision_note:
            note_text = f"{note_text} Decision: {payload.decision_note}"

        self.repo.save_incident(incident)
        self.repo.add_note(
            IncidentNote(
                incident_pk=incident.id,
                author_username=actor_username,
                note_type="decision",
                content=note_text,
            )
        )
        self.audit.record(
            actor_username=actor_username,
            actor_role=actor_role,
            action="incident.status.update",
            resource_type="incident",
            resource_id=incident.incident_id,
            details={"old_status": old_status, "new_status": payload.status},
        )
        return self.get_incident(incident.incident_id)

    def add_note(
        self,
        incident_id: str,
        payload: IncidentNoteCreate,
        actor_username: str,
        actor_role: str,
    ) -> IncidentNote:
        incident = self.get_incident(incident_id)
        note = self.repo.add_note(
            IncidentNote(
                incident_pk=incident.id,
                author_username=actor_username,
                note_type=payload.note_type,
                content=payload.content,
            )
        )
        self.audit.record(
            actor_username=actor_username,
            actor_role=actor_role,
            action="incident.note.add",
            resource_type="incident",
            resource_id=incident.incident_id,
            details={"note_type": payload.note_type},
        )
        return note

    def add_evidence(
        self,
        incident_id: str,
        payload: IncidentEvidenceCreate,
        actor_username: str,
        actor_role: str,
    ) -> IncidentEvidence:
        incident = self.get_incident(incident_id)
        ev = self.repo.add_evidence(
            IncidentEvidence(
                incident_pk=incident.id,
                title=payload.title,
                evidence_type=payload.evidence_type,
                reference_value=payload.reference_value,
                summary=payload.summary,
                is_simulated=payload.is_simulated,
                added_by=actor_username,
            )
        )
        self.audit.record(
            actor_username=actor_username,
            actor_role=actor_role,
            action="incident.evidence.add",
            resource_type="incident",
            resource_id=incident.incident_id,
            details={"evidence_type": payload.evidence_type, "is_simulated": payload.is_simulated},
        )
        return ev

    def attach_event(
        self,
        incident_id: str,
        payload: IncidentEventCreate,
        actor_username: str,
        actor_role: str,
    ) -> IncidentEvent:
        incident = self.get_incident(incident_id)
        event = self.repo.add_event(
            IncidentEvent(
                incident_pk=incident.id,
                event_source=payload.event_source,
                host=payload.host or incident.host,
                user=payload.user or incident.user,
                source_ip=payload.source_ip or incident.source_ip,
                process=payload.process,
                detection_id=payload.detection_id,
                severity=payload.severity,
                evidence_reference=payload.evidence_reference,
                raw_event_json=json.dumps(payload.raw_event, default=str),
                telemetry_timestamp=_ensure_utc(payload.telemetry_timestamp),
                ingestion_timestamp=_ensure_utc(payload.ingestion_timestamp),
            )
        )
        self.audit.record(
            actor_username=actor_username,
            actor_role=actor_role,
            action="incident.event.attach",
            resource_type="incident",
            resource_id=incident.incident_id,
            details={"event_source": payload.event_source},
        )
        return event

    def update_links(
        self,
        incident_id: str,
        payload: IncidentLinksUpdate,
        actor_username: str,
        actor_role: str,
    ) -> Incident:
        incident = self.get_incident(incident_id)
        for det_id in payload.detection_ids:
            if self.detection_repo.get_by_detection_id(det_id) is None:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail=f"Linked detection '{det_id}' not found.",
                )
        for run_id in payload.test_run_ids:
            if self.validation_repo.get_run_by_run_id(run_id) is None:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail=f"Linked test run '{run_id}' not found.",
                )

        existing_dets = set(json.loads(incident.linked_detection_ids_json or "[]"))
        existing_runs = set(json.loads(incident.linked_test_run_ids_json or "[]"))
        existing_mitre = set(json.loads(incident.mitre_mappings_json or "[]"))

        incident.linked_detection_ids_json = json.dumps(
            sorted(existing_dets | set(payload.detection_ids))
        )
        incident.linked_test_run_ids_json = json.dumps(
            sorted(existing_runs | set(payload.test_run_ids))
        )
        incident.mitre_mappings_json = json.dumps(
            sorted(existing_mitre | set(payload.mitre_mappings))
        )

        saved = self.repo.save_incident(incident)
        self.audit.record(
            actor_username=actor_username,
            actor_role=actor_role,
            action="incident.links.update",
            resource_type="incident",
            resource_id=saved.incident_id,
            details={
                "detection_ids": payload.detection_ids,
                "test_run_ids": payload.test_run_ids,
            },
        )
        return saved

    def build_timeline(
        self,
        incident_id: str,
        entry_type: Optional[str] = None,
        host: Optional[str] = None,
        user: Optional[str] = None,
        severity: Optional[str] = None,
        sort_order: str = "asc",
    ) -> List[TimelineEntry]:
        """Build chronological timeline separating telemetry, ingestion, and incident times."""
        incident = self.get_incident(incident_id)
        entries: List[TimelineEntry] = []

        inc_created = _ensure_utc(incident.created_at) or datetime.now(timezone.utc)
        entries.append(
            TimelineEntry(
                entry_type="incident_created",
                sort_timestamp=inc_created,
                timestamp_source="incident",
                telemetry_timestamp=None,
                ingestion_timestamp=None,
                incident_timestamp=inc_created,
                event_source="SentinelX:Incident",
                host=incident.host,
                user=incident.user,
                severity=incident.severity,
                evidence_reference=incident.source_alert,
                summary=f"Incident {incident.incident_id} opened: {incident.title}",
            )
        )

        for ev in incident.events:
            tel_ts = _ensure_utc(ev.telemetry_timestamp)
            ing_ts = _ensure_utc(ev.ingestion_timestamp)
            rec_ts = _ensure_utc(ev.recorded_at) or inc_created
            if tel_ts is not None:
                sort_ts = tel_ts
                ts_source = "telemetry"
            elif ing_ts is not None:
                sort_ts = ing_ts
                ts_source = "ingestion"
            else:
                sort_ts = rec_ts
                ts_source = "incident"

            entries.append(
                TimelineEntry(
                    entry_type="telemetry_event",
                    sort_timestamp=sort_ts,
                    timestamp_source=ts_source,  # type: ignore[arg-type]
                    telemetry_timestamp=tel_ts,
                    ingestion_timestamp=ing_ts,
                    incident_timestamp=rec_ts,
                    event_source=ev.event_source,
                    host=ev.host,
                    user=ev.user,
                    process=ev.process,
                    detection_id=ev.detection_id,
                    severity=ev.severity,
                    evidence_reference=ev.evidence_reference,
                    summary=(
                        f"{ev.event_source} event on host={ev.host or 'N/A'} "
                        f"user={ev.user or 'N/A'}"
                    ),
                )
            )

        for note in incident.notes:
            note_ts = _ensure_utc(note.created_at) or inc_created
            entries.append(
                TimelineEntry(
                    entry_type="note",
                    sort_timestamp=note_ts,
                    timestamp_source="incident",
                    telemetry_timestamp=None,
                    ingestion_timestamp=None,
                    incident_timestamp=note_ts,
                    event_source=f"AnalystNote:{note.note_type}",
                    host=incident.host,
                    user=note.author_username,
                    severity=incident.severity,
                    summary=note.content,
                )
            )

        for item in incident.evidence_items:
            ev_ts = _ensure_utc(item.created_at) or inc_created
            sim_tag = " [SIMULATED]" if item.is_simulated else ""
            entries.append(
                TimelineEntry(
                    entry_type="evidence",
                    sort_timestamp=ev_ts,
                    timestamp_source="incident",
                    telemetry_timestamp=None,
                    ingestion_timestamp=None,
                    incident_timestamp=ev_ts,
                    event_source=f"Evidence:{item.evidence_type}",
                    host=incident.host,
                    user=item.added_by,
                    severity=incident.severity,
                    evidence_reference=item.reference_value,
                    summary=f"{item.title}{sim_tag}: {item.summary}".strip(": "),
                )
            )

        # Filtering
        filtered = entries
        if entry_type:
            filtered = [e for e in filtered if e.entry_type == entry_type]
        if host:
            filtered = [e for e in filtered if host.lower() in e.host.lower()]
        if user:
            filtered = [e for e in filtered if user.lower() in e.user.lower()]
        if severity:
            filtered = [e for e in filtered if e.severity.lower() == severity.lower()]

        reverse = sort_order.lower() == "desc"
        filtered.sort(key=lambda item: item.sort_timestamp, reverse=reverse)
        return filtered
