"""Approval-gated Response Simulator API endpoints."""

from __future__ import annotations

from typing import List, Optional

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.orm import Session

from app.core.deps import get_current_user, require_roles
from app.db.session import get_db
from app.models.response_sim import ResponseSimulation
from app.models.user import User
from app.schemas.response_sim import (
    ResponseApprovalDecision,
    ResponseRequestCreate,
    ResponseSimulationResponse,
)
from app.services.response_service import ResponseService

router = APIRouter(prefix="/responses", tags=["responses"])

ANALYST_ROLES = ("admin", "detection_engineer", "analyst")


@router.get("", response_model=List[ResponseSimulationResponse])
def list_response_actions(
    incident_id: Optional[str] = Query(default=None),
    approval_status: Optional[str] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
) -> List[ResponseSimulation]:
    """List simulated response actions and approval states."""
    return ResponseService(db).list_actions(
        incident_id=incident_id,
        approval_status=approval_status,
        limit=limit,
    )


@router.post(
    "/request",
    response_model=ResponseSimulationResponse,
    status_code=status.HTTP_201_CREATED,
)
def request_response_action(
    payload: ResponseRequestCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(*ANALYST_ROLES)),
) -> ResponseSimulation:
    """Request a simulation-only response action (starts in pending_approval)."""
    return ResponseService(db).request_action(
        payload,
        actor_username=current_user.username,
        actor_role=current_user.role,
    )


@router.post("/{action_id}/approve", response_model=ResponseSimulationResponse)
def approve_response_action(
    action_id: str,
    payload: ResponseApprovalDecision = ResponseApprovalDecision(),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin")),
) -> ResponseSimulation:
    """Approve a pending response simulation (admin role, dual-control enforced)."""
    return ResponseService(db).approve_action(
        action_id=action_id,
        decision=payload,
        actor_username=current_user.username,
        actor_role=current_user.role,
    )


@router.post("/{action_id}/reject", response_model=ResponseSimulationResponse)
def reject_response_action(
    action_id: str,
    payload: ResponseApprovalDecision = ResponseApprovalDecision(),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles("admin")),
) -> ResponseSimulation:
    """Reject a pending response simulation."""
    return ResponseService(db).reject_action(
        action_id=action_id,
        decision=payload,
        actor_username=current_user.username,
        actor_role=current_user.role,
    )


@router.post("/{action_id}/execute", response_model=ResponseSimulationResponse)
def execute_response_action(
    action_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(*ANALYST_ROLES)),
) -> ResponseSimulation:
    """Execute an approved simulated response action (no real OS/network changes)."""
    return ResponseService(db).execute_simulated_action(
        action_id=action_id,
        actor_username=current_user.username,
        actor_role=current_user.role,
    )
