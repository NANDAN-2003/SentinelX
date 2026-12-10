"""Dashboard aggregation schemas grounded in real SentinelX DB and Splunk data."""

from __future__ import annotations

from typing import Dict, List

from pydantic import BaseModel

from app.schemas.incident import IncidentResponse
from app.schemas.simulation import SimulationRunResponse
from app.schemas.splunk import SplunkFiredAlertResponse, SplunkHealthResponse
from app.schemas.validation import TestRunResponse, ValidationSummaryResponse


class ActivityPoint(BaseModel):
    date: str
    validation_runs: int
    incidents_opened: int
    simulations_run: int


class DashboardSummaryResponse(BaseModel):
    is_demo_mode: bool = False
    total_detections: int
    enabled_detections: int
    disabled_detections: int
    validation_summary: ValidationSummaryResponse
    validation_fail_rate_percent: float
    open_incidents: int
    total_incidents: int
    incident_severity_distribution: Dict[str, int]
    mitre_covered_techniques_count: int
    pending_response_approvals: int
    splunk_health: SplunkHealthResponse
    splunk_alerts_available: bool
    recent_alerts: List[SplunkFiredAlertResponse]
    recent_validation_runs: List[TestRunResponse]
    recent_simulation_runs: List[SimulationRunResponse]
    recent_incidents: List[IncidentResponse]
    activity_over_time: List[ActivityPoint]
