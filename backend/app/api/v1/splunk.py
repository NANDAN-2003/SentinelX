"""Splunk integration API endpoints."""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.deps import get_current_user, require_roles
from app.core.rate_limit import heavy_rate_limit
from app.db.session import get_db
from app.integrations.splunk.client import SplunkClient
from app.models.user import User
from app.schemas.splunk import (
    SplunkAlertsListResponse,
    SplunkDetectionRunRequest,
    SplunkHealthResponse,
    SplunkIndexesResponse,
    SplunkPreflightResponse,
    SplunkSearchExecutionResponse,
)
from app.services.splunk_service import SplunkService

router = APIRouter(prefix="/splunk", tags=["splunk"])

ANALYST_ROLES = ("admin", "detection_engineer", "analyst")


def get_splunk_client(settings: Settings = Depends(get_settings)) -> SplunkClient:
    """Provide a configured SplunkClient instance (overridable in tests)."""
    return SplunkClient(settings=settings)


@router.get("/health", response_model=SplunkHealthResponse)
def splunk_health(
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    client: SplunkClient = Depends(get_splunk_client),
    _user: User = Depends(get_current_user),
) -> SplunkHealthResponse:
    """Check Splunk Enterprise REST connectivity, auth, and index access."""
    return SplunkService(db, settings, client).get_health()


@router.post("/detections/{detection_id}/run", response_model=SplunkSearchExecutionResponse)
def run_detection_in_splunk(
    detection_id: str,
    payload: SplunkDetectionRunRequest,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    client: SplunkClient = Depends(get_splunk_client),
    current_user: User = Depends(require_roles(*ANALYST_ROLES)),
    _rate_limit: None = Depends(heavy_rate_limit("splunk")),
) -> SplunkSearchExecutionResponse:
    """Execute an approved stored detection in Splunk Enterprise."""
    return SplunkService(db, settings, client).run_approved_detection(
        detection_id=detection_id,
        request=payload,
        actor_username=current_user.username,
        actor_role=current_user.role,
    )


@router.get("/detections/{detection_id}/preflight", response_model=SplunkPreflightResponse)
def preflight_detection_in_splunk(
    detection_id: str,
    earliest_time: str = Query(default="-15m", max_length=64),
    latest_time: str = Query(default="now", max_length=64),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    client: SplunkClient = Depends(get_splunk_client),
    current_user: User = Depends(require_roles(*ANALYST_ROLES)),
    _rate_limit: None = Depends(heavy_rate_limit("splunk")),
) -> SplunkPreflightResponse:
    """Run Splunk connectivity, time-window, telemetry, and field pre-flight checks."""
    return SplunkService(db, settings, client).preflight_detection(
        detection_id=detection_id,
        earliest_time=earliest_time,
        latest_time=latest_time,
        actor_username=current_user.username,
        actor_role=current_user.role,
    )


@router.get("/events", response_model=SplunkSearchExecutionResponse)
def retrieve_security_events(
    index: Optional[str] = Query(default=None, max_length=64),
    source: Optional[str] = Query(default=None, max_length=128),
    q: Optional[str] = Query(default=None, max_length=128),
    event_code: Optional[str] = Query(default=None, max_length=10),
    host: Optional[str] = Query(default=None, max_length=128),
    user: Optional[str] = Query(default=None, max_length=128),
    source_ip: Optional[str] = Query(default=None, max_length=64),
    earliest_time: str = Query(default="-15m", max_length=64),
    latest_time: str = Query(default="now", max_length=64),
    limit: int = Query(default=50, ge=1, le=500),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    client: SplunkClient = Depends(get_splunk_client),
    current_user: User = Depends(require_roles(*ANALYST_ROLES)),
    _rate_limit: None = Depends(heavy_rate_limit("splunk")),
) -> SplunkSearchExecutionResponse:
    """Retrieve security events from Splunk using safe parameterized filters."""
    return SplunkService(db, settings, client).search_security_events(
        index_name=index,
        source=source,
        keyword=q,
        event_code=event_code,
        host=host,
        user=user,
        source_ip=source_ip,
        earliest_time=earliest_time,
        latest_time=latest_time,
        limit=limit,
        actor_username=current_user.username,
        actor_role=current_user.role,
    )


@router.get("/indexes", response_model=SplunkIndexesResponse)
def list_splunk_indexes(
    include_internal: bool = Query(default=False),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    client: SplunkClient = Depends(get_splunk_client),
    _user: User = Depends(require_roles(*ANALYST_ROLES)),
    _rate_limit: None = Depends(heavy_rate_limit("splunk")),
) -> SplunkIndexesResponse:
    """List available Splunk indexes and event counts."""
    return SplunkService(db, settings, client).list_indexes(include_internal=include_internal)


@router.get("/alerts", response_model=SplunkAlertsListResponse)
def list_triggered_alerts(
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    client: SplunkClient = Depends(get_splunk_client),
    _user: User = Depends(require_roles(*ANALYST_ROLES)),
    _rate_limit: None = Depends(heavy_rate_limit("splunk")),
) -> SplunkAlertsListResponse:
    """Retrieve triggered Splunk alerts where available."""
    return SplunkService(db, settings, client).list_triggered_alerts(limit=limit)
