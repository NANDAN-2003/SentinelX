"""Pydantic schemas for Controlled Security Simulation."""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, Field

ExecutionMode = Literal["synthetic_preview", "splunk_hec"]


class SimulationScenarioResponse(BaseModel):
    id: int
    scenario_id: str
    name: str
    category: str
    platform: str
    description: str
    safety_notes: str
    harmless_command_preview: str
    mitre_technique: str
    linked_detection_id: Optional[str]
    linked_test_id: Optional[str]
    default_event_count: int
    requires_external_confirmation: bool
    is_active: bool
    created_at: datetime

    model_config = {"from_attributes": True}


class SimulationRunRequest(BaseModel):
    execution_mode: ExecutionMode = "synthetic_preview"
    target_environment: str = Field(
        default="isolated_lab",
        min_length=3,
        max_length=64,
        pattern=r"^[a-zA-Z0-9._-]+$",
    )
    event_count: Optional[int] = Field(default=None, ge=1, le=25)
    test_account: str = Field(
        default="SentinelX_Test",
        min_length=2,
        max_length=64,
        pattern=r"^[a-zA-Z0-9._-]+$",
    )
    source_host: str = Field(
        default="SENTINELX-LAB-WIN11",
        min_length=2,
        max_length=64,
        pattern=r"^[a-zA-Z0-9._-]+$",
    )
    source_ip: str = Field(
        default="127.0.0.1",
        min_length=2,
        max_length=64,
        pattern=r"^[0-9a-fA-F.:]+$",
    )
    confirm_execution: bool = False
    confirm_external_target: bool = False
    run_linked_validation: bool = False
    notes: str = Field(default="", max_length=1000)


class SimulationRunResponse(BaseModel):
    id: int
    run_id: str
    scenario_id: str
    execution_mode: str
    target_environment: str
    is_simulated: bool
    confirmation_acknowledged: bool
    external_target_confirmed: bool
    event_count: int
    status: str
    generated_events: List[Dict[str, Any]]
    linked_detection_id: Optional[str]
    linked_test_id: Optional[str]
    linked_validation_run_id: Optional[str]
    notes: str
    executed_by: str
    executed_at: datetime

    @classmethod
    def from_orm_row(cls, row: Any) -> "SimulationRunResponse":
        return cls(
            id=row.id,
            run_id=row.run_id,
            scenario_id=row.scenario_id,
            execution_mode=row.execution_mode,
            target_environment=row.target_environment,
            is_simulated=row.is_simulated,
            confirmation_acknowledged=row.confirmation_acknowledged,
            external_target_confirmed=row.external_target_confirmed,
            event_count=row.event_count,
            status=row.status,
            generated_events=json.loads(row.generated_events_json or "[]"),
            linked_detection_id=row.linked_detection_id,
            linked_test_id=row.linked_test_id,
            linked_validation_run_id=row.linked_validation_run_id,
            notes=row.notes,
            executed_by=row.executed_by,
            executed_at=row.executed_at,
        )


class SeedScenariosResponse(BaseModel):
    created: int
    skipped: int
