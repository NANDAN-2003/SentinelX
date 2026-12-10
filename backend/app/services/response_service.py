"""Approval-gated Response Simulation service (simulation-only, zero real system changes)."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import List, Optional

from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from app.models.incident import IncidentNote
from app.models.response_sim import ResponseSimulation
from app.repositories.incident_repo import IncidentRepository
from app.repositories.response_repo import ResponseRepository
from app.schemas.response_sim import ResponseApprovalDecision, ResponseRequestCreate
from app.services.audit_service import AuditService

SIMULATED_OUTCOME_TEMPLATES = {
    "simulated_account_lock": (
        "SIMULATION ONLY: Recorded simulated account lock for '{target}'. "
        "No real Active Directory or local OS account was locked."
    ),
    "simulated_host_isolation": (
        "SIMULATION ONLY: Recorded simulated network isolation for host '{target}'. "
        "No real endpoint firewall or EDR policy was modified."
    ),
    "simulated_ip_block": (
        "SIMULATION ONLY: Recorded simulated IP block for '{target}'. "
        "No real firewall rule was applied."
    ),
    "simulated_escalation": (
        "SIMULATION ONLY: Recorded simulated Tier-2/IR escalation for '{target}'."
    ),
    "simulated_evidence_collection": (
        "SIMULATION ONLY: Recorded simulated forensic evidence collection request for '{target}'. "
        "No remote endpoint artifact collection was executed."
    ),
}


class ResponseService:
    """Manages request, dual-control approval, rejection, and simulated execution."""

    def __init__(self, db: Session) -> None:
        self.db = db
        self.repo = ResponseRepository(db)
        self.incident_repo = IncidentRepository(db)
        self.audit = AuditService(db)

    def get_action(self, action_id: str) -> ResponseSimulation:
        action = self.repo.get_by_action_id(action_id)
        if action is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Response action '{action_id}' not found.",
            )
        return action

    def list_actions(
        self,
        incident_id: Optional[str] = None,
        approval_status: Optional[str] = None,
        limit: int = 100,
    ) -> List[ResponseSimulation]:
        return self.repo.list_actions(
            incident_id=incident_id,
            approval_status=approval_status,
            limit=limit,
        )

    def request_action(
        self,
        payload: ResponseRequestCreate,
        actor_username: str,
        actor_role: str,
    ) -> ResponseSimulation:
        incident = self.incident_repo.get_by_incident_id(payload.incident_id)
        if incident is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Incident '{payload.incident_id}' not found.",
            )

        action_id = f"RESP-{uuid.uuid4().hex[:10].upper()}"
        audit_entry = self.audit.record(
            actor_username=actor_username,
            actor_role=actor_role,
            action="response.simulation.request",
            resource_type="response_simulation",
            resource_id=action_id,
            details={
                "incident_id": payload.incident_id,
                "action_type": payload.action_type,
                "target": payload.target_identifier,
                "is_simulated": True,
            },
        )

        action = ResponseSimulation(
            action_id=action_id,
            incident_id=payload.incident_id,
            action_type=payload.action_type,
            target_identifier=payload.target_identifier,
            requesting_analyst=actor_username,
            approval_status="pending_approval",
            execution_status="not_executed",
            is_simulated=True,
            reason=payload.reason,
            audit_record_ref=f"audit:{audit_entry.id}",
        )
        return self.repo.create(action)

    def approve_action(
        self,
        action_id: str,
        decision: ResponseApprovalDecision,
        actor_username: str,
        actor_role: str,
    ) -> ResponseSimulation:
        action = self.get_action(action_id)
        if action.approval_status != "pending_approval":
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Action '{action_id}' is already '{action.approval_status}'.",
            )
        if action.requesting_analyst == actor_username:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Dual-control policy forbids approving your own response request.",
            )

        action.approval_status = "approved"
        action.approved_by = actor_username
        action.approval_notes = decision.notes
        action.approved_at = datetime.now(timezone.utc)
        audit_entry = self.audit.record(
            actor_username=actor_username,
            actor_role=actor_role,
            action="response.simulation.approve",
            resource_type="response_simulation",
            resource_id=action.action_id,
            details={"incident_id": action.incident_id, "requested_by": action.requesting_analyst},
        )
        action.audit_record_ref = f"audit:{audit_entry.id}"
        return self.repo.save(action)

    def reject_action(
        self,
        action_id: str,
        decision: ResponseApprovalDecision,
        actor_username: str,
        actor_role: str,
    ) -> ResponseSimulation:
        action = self.get_action(action_id)
        if action.approval_status != "pending_approval":
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Action '{action_id}' is already '{action.approval_status}'.",
            )

        action.approval_status = "rejected"
        action.execution_status = "blocked"
        action.approved_by = actor_username
        action.approval_notes = decision.notes
        action.approved_at = datetime.now(timezone.utc)
        audit_entry = self.audit.record(
            actor_username=actor_username,
            actor_role=actor_role,
            action="response.simulation.reject",
            resource_type="response_simulation",
            resource_id=action.action_id,
            details={"incident_id": action.incident_id},
        )
        action.audit_record_ref = f"audit:{audit_entry.id}"
        return self.repo.save(action)

    def execute_simulated_action(
        self,
        action_id: str,
        actor_username: str,
        actor_role: str,
    ) -> ResponseSimulation:
        action = self.get_action(action_id)
        if action.approval_status != "approved":
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=(
                    f"Action '{action_id}' cannot execute because approval_status "
                    f"is '{action.approval_status}'."
                ),
            )
        if action.execution_status == "simulated_executed":
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Action '{action_id}' has already been executed.",
            )

        template = SIMULATED_OUTCOME_TEMPLATES[action.action_type]
        outcome_msg = template.format(target=action.target_identifier)

        action.execution_status = "simulated_executed"
        action.is_simulated = True
        action.simulated_outcome_message = outcome_msg
        action.executed_at = datetime.now(timezone.utc)

        incident = self.incident_repo.get_by_incident_id(action.incident_id)
        if incident is not None:
            self.incident_repo.add_note(
                IncidentNote(
                    incident_pk=incident.id,
                    author_username=actor_username,
                    note_type="decision",
                    content=f"[{action.action_id}] {outcome_msg}",
                )
            )

        audit_entry = self.audit.record(
            actor_username=actor_username,
            actor_role=actor_role,
            action="response.simulation.execute",
            resource_type="response_simulation",
            resource_id=action.action_id,
            details={
                "incident_id": action.incident_id,
                "action_type": action.action_type,
                "is_simulated": True,
            },
        )
        action.audit_record_ref = f"audit:{audit_entry.id}"
        return self.repo.save(action)
