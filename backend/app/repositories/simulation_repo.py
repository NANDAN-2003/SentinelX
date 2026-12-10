"""Repository for SimulationScenario and SimulationRun persistence."""

from __future__ import annotations

from typing import List, Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.simulation import SimulationRun, SimulationScenario


class SimulationRepository:
    """Encapsulates persistence queries for controlled simulation scenarios and runs."""

    def __init__(self, db: Session) -> None:
        self.db = db

    def get_scenario_by_id(self, scenario_id: str) -> Optional[SimulationScenario]:
        stmt = select(SimulationScenario).where(SimulationScenario.scenario_id == scenario_id)
        return self.db.scalar(stmt)

    def list_scenarios(
        self,
        platform: Optional[str] = None,
        category: Optional[str] = None,
    ) -> List[SimulationScenario]:
        stmt = select(SimulationScenario)
        if platform:
            stmt = stmt.where(SimulationScenario.platform.ilike(platform))
        if category:
            stmt = stmt.where(SimulationScenario.category == category)
        stmt = stmt.order_by(SimulationScenario.scenario_id.asc())
        return list(self.db.scalars(stmt).all())

    def create_scenario(self, scenario: SimulationScenario) -> SimulationScenario:
        self.db.add(scenario)
        self.db.commit()
        self.db.refresh(scenario)
        return scenario

    def create_run(self, run: SimulationRun) -> SimulationRun:
        self.db.add(run)
        self.db.commit()
        self.db.refresh(run)
        return run

    def get_run_by_run_id(self, run_id: str) -> Optional[SimulationRun]:
        stmt = select(SimulationRun).where(SimulationRun.run_id == run_id)
        return self.db.scalar(stmt)

    def list_runs(
        self,
        scenario_id: Optional[str] = None,
        limit: int = 100,
    ) -> List[SimulationRun]:
        stmt = select(SimulationRun)
        if scenario_id:
            stmt = stmt.where(SimulationRun.scenario_id == scenario_id)
        stmt = stmt.order_by(SimulationRun.executed_at.desc(), SimulationRun.id.desc()).limit(limit)
        return list(self.db.scalars(stmt).all())
