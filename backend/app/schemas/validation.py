"""Pydantic schemas for the Detection Validation Engine."""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, Field

TestType = Literal["positive", "negative", "threshold", "boundary", "regression"]
ExpectedAlertOutcome = Literal["should_trigger", "should_not_trigger"]
ObservedAlertOutcome = Literal["triggered", "not_triggered", "unknown"]
ValidationStatus = Literal[
    "PASS",
    "FAIL",
    "DATA_UNAVAILABLE",
    "SPLUNK_UNREACHABLE",
    "EXECUTION_ERROR",
]


class TestCaseCreate(BaseModel):
    test_id: str = Field(..., min_length=4, max_length=64, pattern=r"^[A-Z0-9][A-Z0-9_-]{3,63}$")
    detection_id: str = Field(..., min_length=4, max_length=64)
    test_type: TestType
    scenario_description: str = Field(..., min_length=5, max_length=4000)
    prerequisites: str = Field(default="", max_length=2000)
    prerequisite_spl: Optional[str] = Field(default=None, max_length=10000)
    min_prerequisite_events: int = Field(default=1, ge=0, le=100000)
    expected_behavior: str = Field(..., min_length=5, max_length=2000)
    expected_alert_outcome: ExpectedAlertOutcome
    min_matches: int = Field(default=1, ge=0, le=100000)
    max_matches: Optional[int] = Field(default=None, ge=0, le=100000)
    expected_severity: Optional[Literal["low", "medium", "high", "critical"]] = None
    expected_fields: List[str] = Field(default_factory=list)
    earliest_time: str = Field(default="-15m", min_length=2, max_length=64)
    latest_time: str = Field(default="now", min_length=1, max_length=64)
    is_active: bool = True


class TestCaseResponse(BaseModel):
    id: int
    test_id: str
    detection_id: str
    test_type: str
    scenario_description: str
    prerequisites: str
    prerequisite_spl: Optional[str]
    min_prerequisite_events: int
    expected_behavior: str
    expected_alert_outcome: str
    min_matches: int
    max_matches: Optional[int]
    expected_severity: Optional[str]
    expected_fields: List[str]
    earliest_time: str
    latest_time: str
    is_active: bool
    created_by: str
    created_at: datetime
    updated_at: datetime

    @classmethod
    def from_orm_row(cls, row: Any) -> "TestCaseResponse":
        return cls(
            id=row.id,
            test_id=row.test_id,
            detection_id=row.detection_id,
            test_type=row.test_type,
            scenario_description=row.scenario_description,
            prerequisites=row.prerequisites,
            prerequisite_spl=row.prerequisite_spl,
            min_prerequisite_events=row.min_prerequisite_events,
            expected_behavior=row.expected_behavior,
            expected_alert_outcome=row.expected_alert_outcome,
            min_matches=row.min_matches,
            max_matches=row.max_matches,
            expected_severity=row.expected_severity,
            expected_fields=json.loads(row.expected_fields_json or "[]"),
            earliest_time=row.earliest_time,
            latest_time=row.latest_time,
            is_active=row.is_active,
            created_by=row.created_by,
            created_at=row.created_at,
            updated_at=row.updated_at,
        )


class TestRunRequest(BaseModel):
    earliest_time: Optional[str] = Field(default=None, min_length=2, max_length=64)
    latest_time: Optional[str] = Field(default=None, min_length=1, max_length=64)
    allow_disabled: bool = False


class TestRunResponse(BaseModel):
    id: int
    run_id: str
    test_id: str
    detection_id: str
    detection_version: int
    test_type: str
    expected_alert_outcome: str
    observed_alert_outcome: str
    status: str
    actual_behavior: str
    failure_reason: Optional[str]
    evidence: Dict[str, Any]
    matched_count: int
    duration_ms: float
    detection_latency_seconds: Optional[float]
    splunk_sid: Optional[str]
    executed_by: str
    executed_at: datetime

    @classmethod
    def from_orm_row(cls, row: Any) -> "TestRunResponse":
        return cls(
            id=row.id,
            run_id=row.run_id,
            test_id=row.test_id,
            detection_id=row.detection_id,
            detection_version=row.detection_version,
            test_type=row.test_type,
            expected_alert_outcome=row.expected_alert_outcome,
            observed_alert_outcome=row.observed_alert_outcome,
            status=row.status,
            actual_behavior=row.actual_behavior,
            failure_reason=row.failure_reason,
            evidence=json.loads(row.evidence_json or "{}"),
            matched_count=row.matched_count,
            duration_ms=row.duration_ms,
            detection_latency_seconds=row.detection_latency_seconds,
            splunk_sid=row.splunk_sid,
            executed_by=row.executed_by,
            executed_at=row.executed_at,
        )


class ValidationSummaryResponse(BaseModel):
    total_test_cases: int
    total_runs: int
    pass_count: int
    fail_count: int
    data_unavailable_count: int
    splunk_unreachable_count: int
    execution_error_count: int
    pass_rate_percent: float


class SeedDefaultsResponse(BaseModel):
    created: int
    skipped: int
