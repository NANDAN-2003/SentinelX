"""Pydantic schemas for Approval-Gated Response Simulation."""

from __future__ import annotations

from datetime import datetime
from typing import Literal, Optional

from pydantic import BaseModel, Field

ResponseActionType = Literal[
    "simulated_account_lock",
    "simulated_host_isolation",
    "simulated_ip_block",
    "simulated_escalation",
    "simulated_evidence_collection",
]


class ResponseRequestCreate(BaseModel):
    incident_id: str = Field(..., min_length=4, max_length=64)
    action_type: ResponseActionType
    target_identifier: str = Field(..., min_length=1, max_length=255)
    reason: str = Field(..., min_length=5, max_length=2000)


class ResponseApprovalDecision(BaseModel):
    notes: str = Field(default="", max_length=2000)


class ResponseSimulationResponse(BaseModel):
    id: int
    action_id: str
    incident_id: str
    action_type: str
    target_identifier: str
    requesting_analyst: str
    approval_status: str
    approved_by: Optional[str]
    approval_notes: str
    execution_status: str
    is_simulated: bool
    reason: str
    simulated_outcome_message: str
    audit_record_ref: str
    requested_at: datetime
    approved_at: Optional[datetime]
    executed_at: Optional[datetime]

    model_config = {"from_attributes": True}
