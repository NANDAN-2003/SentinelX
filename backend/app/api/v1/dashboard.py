"""SOC Dashboard metrics API endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.api.v1.splunk import get_splunk_client
from app.core.config import Settings, get_settings
from app.core.deps import get_current_user
from app.db.session import get_db
from app.integrations.splunk.client import SplunkClient
from app.models.user import User
from app.schemas.dashboard import DashboardSummaryResponse
from app.services.dashboard_service import DashboardService

router = APIRouter(prefix="/dashboard", tags=["dashboard"])


@router.get("/summary", response_model=DashboardSummaryResponse)
def get_dashboard_summary(
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
    splunk_client: SplunkClient = Depends(get_splunk_client),
    _user: User = Depends(get_current_user),
) -> DashboardSummaryResponse:
    """Return real SOC dashboard metrics from SentinelX database and Splunk REST API."""
    return DashboardService(db, settings, splunk_client).get_real_summary()


@router.get("/demo", response_model=DashboardSummaryResponse)
def get_dashboard_demo_preview(
    _user: User = Depends(get_current_user),
) -> DashboardSummaryResponse:
    """Return explicitly labeled demo-mode sample metrics when user opts into Demo Mode."""
    return DashboardService.get_demo_preview()
