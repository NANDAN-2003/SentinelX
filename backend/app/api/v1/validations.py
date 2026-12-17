"""Detection Validation Engine API endpoints."""

from __future__ import annotations

from typing import List, Optional

from fastapi import APIRouter, Depends, Query, status
from fastapi.responses import PlainTextResponse
from sqlalchemy.orm import Session

from app.api.v1.splunk import get_splunk_client
from app.core.deps import get_current_user, require_roles
from app.core.rate_limit import heavy_rate_limit
from app.db.session import get_db
from app.integrations.splunk.client import SplunkClient
from app.models.user import User
from app.schemas.validation import (
    SeedDefaultsResponse,
    TestCaseCreate,
    TestCaseResponse,
    TestRunRequest,
    TestRunResponse,
    ValidationSummaryResponse,
)
from app.services.validation_service import ValidationService

router = APIRouter(prefix="/validations", tags=["validations"])

ENGINEER_ROLES = ("admin", "detection_engineer")
RUNNER_ROLES = ("admin", "detection_engineer", "analyst")


@router.get("/cases", response_model=List[TestCaseResponse])
def list_test_cases(
    detection_id: Optional[str] = Query(default=None),
    test_type: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
) -> List[TestCaseResponse]:
    """List detection validation test cases."""
    rows = ValidationService(db).list_test_cases(detection_id=detection_id, test_type=test_type)
    return [TestCaseResponse.from_orm_row(r) for r in rows]


@router.post("/cases", response_model=TestCaseResponse, status_code=status.HTTP_201_CREATED)
def create_test_case(
    payload: TestCaseCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(*ENGINEER_ROLES)),
) -> TestCaseResponse:
    """Create a structured validation test case for a detection."""
    row = ValidationService(db).create_test_case(
        payload,
        actor_username=current_user.username,
        actor_role=current_user.role,
    )
    return TestCaseResponse.from_orm_row(row)


@router.post("/seed-defaults", response_model=SeedDefaultsResponse)
def seed_default_test_cases(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(*ENGINEER_ROLES)),
) -> SeedDefaultsResponse:
    """Seed canonical positive, negative, and boundary test cases for SENTINELX-WIN-001."""
    return ValidationService(db).seed_default_cases(
        actor_username=current_user.username,
        actor_role=current_user.role,
    )


@router.post("/cases/{test_id}/run", response_model=TestRunResponse)
def execute_test_case(
    test_id: str,
    payload: TestRunRequest = TestRunRequest(),
    db: Session = Depends(get_db),
    client: SplunkClient = Depends(get_splunk_client),
    current_user: User = Depends(require_roles(*RUNNER_ROLES)),
    _rate_limit: None = Depends(heavy_rate_limit("validation")),
) -> TestRunResponse:
    """Execute a detection validation test case against Splunk Enterprise."""
    row = ValidationService(db).execute_test_case(
        test_id=test_id,
        request=payload,
        client=client,
        actor_username=current_user.username,
        actor_role=current_user.role,
    )
    return TestRunResponse.from_orm_row(row)


@router.get("/runs", response_model=List[TestRunResponse])
def list_test_runs(
    detection_id: Optional[str] = Query(default=None),
    test_id: Optional[str] = Query(default=None),
    status_filter: Optional[str] = Query(default=None, alias="status"),
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
) -> List[TestRunResponse]:
    """List validation test run history."""
    rows = ValidationService(db).list_test_runs(
        detection_id=detection_id,
        test_id=test_id,
        status_filter=status_filter,
        limit=limit,
    )
    return [TestRunResponse.from_orm_row(r) for r in rows]


@router.get("/runs/{run_id}/report", response_class=PlainTextResponse)
def get_run_markdown_report(
    run_id: str,
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
) -> str:
    """Export a validation run as a Markdown report."""
    return ValidationService(db).render_run_markdown(run_id)


@router.get("/summary", response_model=ValidationSummaryResponse)
def get_validation_summary(
    detection_id: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
) -> ValidationSummaryResponse:
    """Compute real pass/fail/unavailable/unreachable validation summary metrics."""
    return ValidationService(db).get_summary(detection_id=detection_id)
