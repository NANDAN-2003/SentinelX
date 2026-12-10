"""Incident Management, Chronological Timeline, and Explainable Correlation endpoints."""

from __future__ import annotations

from typing import List, Optional

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.orm import Session

from app.core.deps import get_current_user, require_roles
from app.db.session import get_db
from app.models.incident import IncidentNote
from app.models.user import User
from app.schemas.incident import (
    CorrelationGroupResponse,
    CorrelationRunRequest,
    IncidentCreate,
    IncidentDetailResponse,
    IncidentEventCreate,
    IncidentEventResponse,
    IncidentEvidenceCreate,
    IncidentEvidenceResponse,
    IncidentFromSplunkAlertRequest,
    IncidentLinksUpdate,
    IncidentNoteCreate,
    IncidentNoteResponse,
    IncidentResponse,
    IncidentStatusUpdate,
    TimelineEntry,
)
from app.services.correlation_service import CorrelationService
from app.services.incident_service import IncidentService

router = APIRouter(tags=["incidents"])

ANALYST_ROLES = ("admin", "detection_engineer", "analyst")


def _to_detail_response(incident: object) -> IncidentDetailResponse:
    base = IncidentResponse.from_orm_row(incident)
    return IncidentDetailResponse(
        **base.model_dump(),
        events=[IncidentEventResponse.from_orm_row(e) for e in incident.events],  # type: ignore[attr-defined]
        notes=[IncidentNoteResponse.model_validate(n) for n in incident.notes],  # type: ignore[attr-defined]
        evidence_items=[
            IncidentEvidenceResponse.model_validate(ev) for ev in incident.evidence_items  # type: ignore[attr-defined]
        ],
    )


@router.get("/incidents", response_model=List[IncidentResponse])
def list_incidents(
    status_filter: Optional[str] = Query(default=None, alias="status"),
    severity: Optional[str] = Query(default=None),
    host: Optional[str] = Query(default=None),
    user: Optional[str] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
) -> List[IncidentResponse]:
    """List incidents with optional status, severity, host, and user filters."""
    rows = IncidentService(db).list_incidents(
        status_filter=status_filter,
        severity=severity,
        host=host,
        user=user,
        limit=limit,
    )
    return [IncidentResponse.from_orm_row(r) for r in rows]


@router.post(
    "/incidents",
    response_model=IncidentDetailResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_incident(
    payload: IncidentCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(*ANALYST_ROLES)),
) -> IncidentDetailResponse:
    """Create an incident from analyst-selected events."""
    row = IncidentService(db).create_incident(
        payload,
        actor_username=current_user.username,
        actor_role=current_user.role,
    )
    return _to_detail_response(row)


@router.post(
    "/incidents/from-splunk-alert",
    response_model=IncidentDetailResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_incident_from_splunk_alert(
    payload: IncidentFromSplunkAlertRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(*ANALYST_ROLES)),
) -> IncidentDetailResponse:
    """Create an incident from a Splunk fired alert and sample events."""
    row = IncidentService(db).create_from_splunk_alert(
        payload,
        actor_username=current_user.username,
        actor_role=current_user.role,
    )
    return _to_detail_response(row)


@router.get("/incidents/{incident_id}", response_model=IncidentDetailResponse)
def get_incident(
    incident_id: str,
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
) -> IncidentDetailResponse:
    """Retrieve full incident details including events, notes, and evidence."""
    return _to_detail_response(IncidentService(db).get_incident(incident_id))


@router.patch("/incidents/{incident_id}/status", response_model=IncidentDetailResponse)
def update_incident_status(
    incident_id: str,
    payload: IncidentStatusUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(*ANALYST_ROLES)),
) -> IncidentDetailResponse:
    """Update incident status, resolution details, and decision log."""
    row = IncidentService(db).update_status(
        incident_id,
        payload,
        actor_username=current_user.username,
        actor_role=current_user.role,
    )
    return _to_detail_response(row)


@router.post(
    "/incidents/{incident_id}/notes",
    response_model=IncidentNoteResponse,
    status_code=status.HTTP_201_CREATED,
)
def add_incident_note(
    incident_id: str,
    payload: IncidentNoteCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(*ANALYST_ROLES)),
) -> IncidentNote:
    """Add an analyst note or investigation decision."""
    return IncidentService(db).add_note(
        incident_id,
        payload,
        actor_username=current_user.username,
        actor_role=current_user.role,
    )


@router.post(
    "/incidents/{incident_id}/evidence",
    response_model=IncidentEvidenceResponse,
    status_code=status.HTTP_201_CREATED,
)
def add_incident_evidence(
    incident_id: str,
    payload: IncidentEvidenceCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(*ANALYST_ROLES)),
) -> object:
    """Attach an evidence reference to an incident."""
    return IncidentService(db).add_evidence(
        incident_id,
        payload,
        actor_username=current_user.username,
        actor_role=current_user.role,
    )


@router.post(
    "/incidents/{incident_id}/events",
    response_model=IncidentEventResponse,
    status_code=status.HTTP_201_CREATED,
)
def attach_incident_event(
    incident_id: str,
    payload: IncidentEventCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(*ANALYST_ROLES)),
) -> IncidentEventResponse:
    """Attach a telemetry event to an incident without inventing timestamps."""
    row = IncidentService(db).attach_event(
        incident_id,
        payload,
        actor_username=current_user.username,
        actor_role=current_user.role,
    )
    return IncidentEventResponse.from_orm_row(row)


@router.patch("/incidents/{incident_id}/links", response_model=IncidentDetailResponse)
def update_incident_links(
    incident_id: str,
    payload: IncidentLinksUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(*ANALYST_ROLES)),
) -> IncidentDetailResponse:
    """Link related detections, validation test runs, or MITRE mappings to an incident."""
    row = IncidentService(db).update_links(
        incident_id,
        payload,
        actor_username=current_user.username,
        actor_role=current_user.role,
    )
    return _to_detail_response(row)


@router.get("/incidents/{incident_id}/timeline", response_model=List[TimelineEntry])
def get_incident_timeline(
    incident_id: str,
    entry_type: Optional[str] = Query(default=None),
    host: Optional[str] = Query(default=None),
    user: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    sort_order: str = Query(default="asc", pattern=r"^(asc|desc)$"),
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
) -> List[TimelineEntry]:
    """Return chronological timeline distinguishing telemetry, ingestion, and incident times."""
    return IncidentService(db).build_timeline(
        incident_id=incident_id,
        entry_type=entry_type,
        host=host,
        user=user,
        severity=severity,
        sort_order=sort_order,
    )


@router.get("/correlations", response_model=List[CorrelationGroupResponse])
def list_correlations(
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
) -> List[CorrelationGroupResponse]:
    """List explainable incident correlation groups."""
    rows = CorrelationService(db).list_groups(limit=limit)
    return [CorrelationGroupResponse.from_orm_row(r) for r in rows]


@router.post("/correlations/run", response_model=List[CorrelationGroupResponse])
def run_correlations(
    payload: CorrelationRunRequest = CorrelationRunRequest(),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(*ANALYST_ROLES)),
) -> List[CorrelationGroupResponse]:
    """Run explainable correlation across incidents."""
    rows = CorrelationService(db).run_correlation(
        request=payload,
        actor_username=current_user.username,
        actor_role=current_user.role,
    )
    return [CorrelationGroupResponse.from_orm_row(r) for r in rows]
