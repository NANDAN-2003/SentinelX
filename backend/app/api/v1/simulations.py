"""Controlled Security Simulation API endpoints."""

from __future__ import annotations

from typing import List, Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.api.v1.splunk import get_splunk_client
from app.core.config import Settings, get_settings
from app.core.deps import get_current_user, require_roles
from app.core.rate_limit import heavy_rate_limit
from app.db.session import get_db
from app.integrations.splunk.client import SplunkClient
from app.integrations.splunk.hec_client import SplunkHecClient
from app.models.simulation import SimulationScenario
from app.models.user import User
from app.schemas.simulation import (
    SeedScenariosResponse,
    SimulationRunRequest,
    SimulationRunResponse,
    SimulationScenarioResponse,
)
from app.services.simulation_service import SimulationService

router = APIRouter(prefix="/simulations", tags=["simulations"])

ENGINEER_ROLES = ("admin", "detection_engineer")
RUNNER_ROLES = ("admin", "detection_engineer", "analyst")


def get_hec_client(settings: Settings = Depends(get_settings)) -> SplunkHecClient:
    """Provide a configured SplunkHecClient (overridable in tests)."""
    return SplunkHecClient(settings=settings)


@router.get("/scenarios", response_model=List[SimulationScenarioResponse])
def list_scenarios(
    platform: Optional[str] = Query(default=None),
    category: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
) -> List[SimulationScenario]:
    """List pre-approved safe security simulation scenarios."""
    return SimulationService(db).list_scenarios(platform=platform, category=category)


@router.post("/seed-defaults", response_model=SeedScenariosResponse)
def seed_default_scenarios(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(*ENGINEER_ROLES)),
) -> SeedScenariosResponse:
    """Seed built-in safe simulation scenarios."""
    return SimulationService(db).seed_default_scenarios(
        actor_username=current_user.username,
        actor_role=current_user.role,
    )


@router.post("/scenarios/{scenario_id}/run", response_model=SimulationRunResponse)
def run_simulation(
    scenario_id: str,
    payload: SimulationRunRequest,
    db: Session = Depends(get_db),
    hec_client: SplunkHecClient = Depends(get_hec_client),
    splunk_client: SplunkClient = Depends(get_splunk_client),
    current_user: User = Depends(require_roles(*RUNNER_ROLES)),
    _rate_limit: None = Depends(heavy_rate_limit("simulation")),
) -> SimulationRunResponse:
    """Execute a controlled, benign simulation with explicit confirmation."""
    row = SimulationService(db).run_simulation(
        scenario_id=scenario_id,
        request=payload,
        hec_client=hec_client,
        splunk_client=splunk_client,
        actor_username=current_user.username,
        actor_role=current_user.role,
    )
    return SimulationRunResponse.from_orm_row(row)


@router.get("/runs", response_model=List[SimulationRunResponse])
def list_simulation_runs(
    scenario_id: Optional[str] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
) -> List[SimulationRunResponse]:
    """List controlled simulation run history."""
    rows = SimulationService(db).list_runs(scenario_id=scenario_id, limit=limit)
    return [SimulationRunResponse.from_orm_row(r) for r in rows]


@router.get("/runs/{run_id}", response_model=SimulationRunResponse)
def get_simulation_run(
    run_id: str,
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
) -> SimulationRunResponse:
    """Retrieve details and generated synthetic events for a simulation run."""
    row = SimulationService(db).get_run(run_id)
    return SimulationRunResponse.from_orm_row(row)
