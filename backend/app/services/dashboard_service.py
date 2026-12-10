"""SOC Dashboard aggregation service backed strictly by DB records and live Splunk state."""

from __future__ import annotations

from collections import defaultdict
from typing import Dict, List

from sqlalchemy.orm import Session

from app.core.config import Settings
from app.integrations.splunk.client import SplunkClient
from app.integrations.splunk.exceptions import SplunkError
from app.repositories.detection_repo import DetectionRepository
from app.repositories.incident_repo import IncidentRepository
from app.repositories.response_repo import ResponseRepository
from app.repositories.simulation_repo import SimulationRepository
from app.repositories.validation_repo import ValidationRepository
from app.schemas.dashboard import ActivityPoint, DashboardSummaryResponse
from app.schemas.incident import IncidentResponse
from app.schemas.simulation import SimulationRunResponse
from app.schemas.splunk import SplunkFiredAlertResponse, SplunkHealthResponse
from app.schemas.validation import TestRunResponse, ValidationSummaryResponse
from app.services.mitre_service import MitreService
from app.services.splunk_service import SplunkService
from app.services.validation_service import ValidationService


class DashboardService:
    """Computes real SOC dashboard metrics from SentinelX DB and Splunk REST."""

    def __init__(self, db: Session, settings: Settings, splunk_client: SplunkClient) -> None:
        self.db = db
        self.settings = settings
        self.splunk_client = splunk_client
        self.detection_repo = DetectionRepository(db)
        self.validation_repo = ValidationRepository(db)
        self.simulation_repo = SimulationRepository(db)
        self.incident_repo = IncidentRepository(db)
        self.response_repo = ResponseRepository(db)

    def get_real_summary(self) -> DashboardSummaryResponse:
        detections = self.detection_repo.list_filtered()
        total_dets = len(detections)
        enabled_dets = sum(1 for d in detections if d.status == "enabled")
        disabled_dets = sum(1 for d in detections if d.status == "disabled")

        val_summary = ValidationService(self.db).get_summary()
        fail_rate = (
            round((val_summary.fail_count / val_summary.total_runs) * 100.0, 2)
            if val_summary.total_runs > 0
            else 0.0
        )

        incidents = self.incident_repo.list_incidents(limit=500)
        open_incidents = sum(
            1 for i in incidents if i.status in ("new", "investigating", "contained")
        )
        sev_dist: Dict[str, int] = {"low": 0, "medium": 0, "high": 0, "critical": 0}
        for inc in incidents:
            key = inc.severity.lower()
            sev_dist[key] = sev_dist.get(key, 0) + 1

        mitre_cov = MitreService(self.db).compute_coverage()
        pending_approvals = len(
            self.response_repo.list_actions(approval_status="pending_approval", limit=500)
        )

        splunk_service = SplunkService(self.db, self.settings, self.splunk_client)
        splunk_health = splunk_service.get_health()
        recent_alerts: List[SplunkFiredAlertResponse] = []
        alerts_available = False
        if splunk_health.status == "connected":
            try:
                recent_alerts = splunk_service.list_triggered_alerts(limit=10).alerts
                alerts_available = True
            except SplunkError:
                alerts_available = False

        val_runs = self.validation_repo.list_runs(limit=100)
        sim_runs = self.simulation_repo.list_runs(limit=100)

        activity_buckets: Dict[str, Dict[str, int]] = defaultdict(
            lambda: {"validation_runs": 0, "incidents_opened": 0, "simulations_run": 0}
        )
        for r in val_runs:
            day = r.executed_at.strftime("%Y-%m-%d")
            activity_buckets[day]["validation_runs"] += 1
        for i in incidents:
            day = i.created_at.strftime("%Y-%m-%d")
            activity_buckets[day]["incidents_opened"] += 1
        for s in sim_runs:
            day = s.executed_at.strftime("%Y-%m-%d")
            activity_buckets[day]["simulations_run"] += 1

        activity_points = [
            ActivityPoint(
                date=day,
                validation_runs=counts["validation_runs"],
                incidents_opened=counts["incidents_opened"],
                simulations_run=counts["simulations_run"],
            )
            for day, counts in sorted(activity_buckets.items())
        ]

        return DashboardSummaryResponse(
            is_demo_mode=False,
            total_detections=total_dets,
            enabled_detections=enabled_dets,
            disabled_detections=disabled_dets,
            validation_summary=val_summary,
            validation_fail_rate_percent=fail_rate,
            open_incidents=open_incidents,
            total_incidents=len(incidents),
            incident_severity_distribution=sev_dist,
            mitre_covered_techniques_count=mitre_cov.covered_techniques_count,
            pending_response_approvals=pending_approvals,
            splunk_health=splunk_health,
            splunk_alerts_available=alerts_available,
            recent_alerts=recent_alerts[:5],
            recent_validation_runs=[TestRunResponse.from_orm_row(r) for r in val_runs[:5]],
            recent_simulation_runs=[SimulationRunResponse.from_orm_row(s) for s in sim_runs[:5]],
            recent_incidents=[IncidentResponse.from_orm_row(i) for i in incidents[:5]],
            activity_over_time=activity_points,
        )

    @staticmethod
    def get_demo_preview() -> DashboardSummaryResponse:
        """Explicitly labeled demo-mode sample dataset (never returned by /summary)."""
        return DashboardSummaryResponse(
            is_demo_mode=True,
            total_detections=4,
            enabled_detections=3,
            disabled_detections=1,
            validation_summary=ValidationSummaryResponse(
                total_test_cases=6,
                total_runs=10,
                pass_count=8,
                fail_count=1,
                data_unavailable_count=1,
                splunk_unreachable_count=0,
                execution_error_count=0,
                pass_rate_percent=80.0,
            ),
            validation_fail_rate_percent=10.0,
            open_incidents=2,
            total_incidents=3,
            incident_severity_distribution={"low": 0, "medium": 1, "high": 2, "critical": 0},
            mitre_covered_techniques_count=3,
            pending_response_approvals=1,
            splunk_health=SplunkHealthResponse(
                status="connected",
                configured=True,
                base_url="https://demo-splunk.local:8089",
                verify_tls=True,
                default_index="main",
                splunk_version="9.3.1 (Demo)",
                server_name="demo-splunk",
                index_accessible=True,
                latency_ms=18.5,
                message="DEMO MODE: Illustrative sample data only.",
            ),
            splunk_alerts_available=True,
            recent_alerts=[
                SplunkFiredAlertResponse(
                    alert_name="SentinelX - Windows Brute Force Detection (DEMO)",
                    triggered_time="2026-12-10T10:00:00Z",
                    severity="high",
                    triggered_alerts=1,
                    savedsearch_name="SentinelX - Windows Brute Force Detection",
                    sid="demo-sid-001",
                )
            ],
            recent_validation_runs=[],
            recent_simulation_runs=[],
            recent_incidents=[],
            activity_over_time=[
                ActivityPoint(
                    date="2026-12-09",
                    validation_runs=4,
                    incidents_opened=1,
                    simulations_run=2,
                ),
                ActivityPoint(
                    date="2026-12-10",
                    validation_runs=6,
                    incidents_opened=2,
                    simulations_run=3,
                ),
            ],
        )
