"""Detection Validation Engine service."""

from __future__ import annotations

import json
import re
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from app.integrations.splunk.client import SplunkClient, SplunkSearchResult
from app.integrations.splunk.exceptions import (
    SplunkAuthError,
    SplunkConfigError,
    SplunkError,
    SplunkTLSError,
    SplunkUnreachableError,
)
from app.integrations.splunk.spl_guard import check_spl_safety, validate_time_spec
from app.models.validation import DetectionTestCase, DetectionTestRun
from app.repositories.detection_repo import DetectionRepository
from app.repositories.validation_repo import ValidationRepository
from app.schemas.validation import (
    SeedDefaultsResponse,
    TestCaseCreate,
    TestRunRequest,
    ValidationSummaryResponse,
)
from app.services.audit_service import AuditService


def _parse_splunk_time(raw_time: Any) -> Optional[datetime]:
    if not raw_time or not isinstance(raw_time, str):
        return None
    cleaned = raw_time.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(cleaned)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def _compute_latency_seconds(
    rows: List[Dict[str, Any]], executed_at: datetime
) -> Optional[float]:
    parsed_times = [_parse_splunk_time(row.get("_time")) for row in rows if isinstance(row, dict)]
    valid_times = [dt for dt in parsed_times if dt is not None]
    if not valid_times:
        return None
    latest_event_dt = max(valid_times)
    diff = (executed_at - latest_event_dt).total_seconds()
    return round(max(0.0, diff), 3)


def _extract_prereq_count(prereq_result: SplunkSearchResult) -> int:
    if prereq_result.results:
        first_row = prereq_result.results[0]
        for key in ("count", "event_count", "total"):
            if key in first_row:
                try:
                    return int(first_row[key])
                except (TypeError, ValueError):
                    pass
    return int(prereq_result.result_count)


def evaluate_test_outcome(
    test_case: DetectionTestCase,
    result: SplunkSearchResult,
) -> Tuple[str, str, str, Optional[str]]:
    """Evaluate detection search results against expected validation criteria.

    Returns (status, observed_alert_outcome, actual_behavior, failure_reason).
    """
    count = result.result_count
    observed = "triggered" if count > 0 else "not_triggered"
    expected_fields: List[str] = json.loads(test_case.expected_fields_json or "[]")

    if test_case.expected_alert_outcome == "should_trigger":
        if count < test_case.min_matches:
            return (
                "FAIL",
                observed,
                (
                    f"Detection returned {count} matching result(s); "
                    f"expected at least {test_case.min_matches}."
                ),
                (
                    f"Detection missed expected alert: observed {count} match(es), "
                    f"minimum required is {test_case.min_matches}."
                ),
            )
        if test_case.max_matches is not None and count > test_case.max_matches:
            return (
                "FAIL",
                observed,
                (
                    f"Detection returned {count} matching result(s); "
                    f"exceeded max {test_case.max_matches}."
                ),
                f"Result count {count} exceeded upper bound {test_case.max_matches}.",
            )

        if result.results:
            first_row = result.results[0]
            if test_case.expected_severity:
                obs_sev = str(first_row.get("severity") or "").strip().lower()
                if obs_sev != test_case.expected_severity.lower():
                    return (
                        "FAIL",
                        observed,
                        (
                            f"Detection triggered ({count} match(es)) "
                            f"with severity '{obs_sev or 'missing'}'."
                        ),
                        (
                            f"Expected severity '{test_case.expected_severity}' "
                            f"but observed '{obs_sev or 'missing'}'."
                        ),
                    )
            missing_fields = [f for f in expected_fields if f not in first_row]
            if missing_fields:
                return (
                    "FAIL",
                    observed,
                    (
                        f"Detection triggered ({count} match(es)) "
                        f"but omitted fields: {missing_fields}."
                    ),
                    f"Missing expected output fields: {', '.join(missing_fields)}.",
                )

        return (
            "PASS",
            observed,
            f"Detection triggered as expected with {count} matching result(s).",
            None,
        )

    # expected_alert_outcome == "should_not_trigger"
    allowed_max = test_case.max_matches if test_case.max_matches is not None else 0
    if count > allowed_max:
        return (
            "FAIL",
            observed,
            f"Detection triggered unexpectedly with {count} matching result(s).",
            f"False positive: expected no trigger (<= {allowed_max}), observed {count} match(es).",
        )
    return (
        "PASS",
        observed,
        f"Detection did not trigger ({count} matching result(s)), matching negative expectation.",
        None,
    )


class ValidationService:
    """Manages validation test cases, execution, evaluation, and reporting."""

    def __init__(self, db: Session) -> None:
        self.db = db
        self.repo = ValidationRepository(db)
        self.detection_repo = DetectionRepository(db)
        self.audit = AuditService(db)

    def create_test_case(
        self,
        payload: TestCaseCreate,
        actor_username: str,
        actor_role: str,
    ) -> DetectionTestCase:
        if self.detection_repo.get_by_detection_id(payload.detection_id) is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Detection '{payload.detection_id}' not found.",
            )
        if self.repo.get_case_by_test_id(payload.test_id) is not None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Test case '{payload.test_id}' already exists.",
            )

        if payload.prerequisite_spl:
            spl_errors = check_spl_safety(payload.prerequisite_spl)
            if spl_errors:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                    detail={"message": "Unsafe prerequisite SPL.", "errors": spl_errors},
                )

        try:
            earliest = validate_time_spec(payload.earliest_time, "earliest_time")
            latest = validate_time_spec(payload.latest_time, "latest_time")
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=str(exc),
            ) from exc

        if payload.max_matches is not None and payload.max_matches < payload.min_matches:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="max_matches cannot be less than min_matches.",
            )

        case = DetectionTestCase(
            test_id=payload.test_id,
            detection_id=payload.detection_id,
            test_type=payload.test_type,
            scenario_description=payload.scenario_description,
            prerequisites=payload.prerequisites,
            prerequisite_spl=payload.prerequisite_spl,
            min_prerequisite_events=payload.min_prerequisite_events,
            expected_behavior=payload.expected_behavior,
            expected_alert_outcome=payload.expected_alert_outcome,
            min_matches=payload.min_matches,
            max_matches=payload.max_matches,
            expected_severity=payload.expected_severity,
            expected_fields_json=json.dumps(payload.expected_fields),
            earliest_time=earliest,
            latest_time=latest,
            is_active=payload.is_active,
            created_by=actor_username,
        )
        created = self.repo.create_case(case)
        self.audit.record(
            actor_username=actor_username,
            actor_role=actor_role,
            action="validation.case.create",
            resource_type="detection_test_case",
            resource_id=created.test_id,
            details={"detection_id": created.detection_id, "test_type": created.test_type},
        )
        return created

    def list_test_cases(
        self,
        detection_id: Optional[str] = None,
        test_type: Optional[str] = None,
    ) -> List[DetectionTestCase]:
        return self.repo.list_cases(detection_id=detection_id, test_type=test_type)

    def get_test_case(self, test_id: str) -> DetectionTestCase:
        case = self.repo.get_case_by_test_id(test_id)
        if case is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Test case '{test_id}' not found.",
            )
        return case

    def list_test_runs(
        self,
        detection_id: Optional[str] = None,
        test_id: Optional[str] = None,
        status_filter: Optional[str] = None,
        limit: int = 100,
    ) -> List[DetectionTestRun]:
        return self.repo.list_runs(
            detection_id=detection_id,
            test_id=test_id,
            status_filter=status_filter,
            limit=limit,
        )

    def get_test_run(self, run_id: str) -> DetectionTestRun:
        run = self.repo.get_run_by_run_id(run_id)
        if run is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Test run '{run_id}' not found.",
            )
        return run

    def execute_test_case(
        self,
        test_id: str,
        request: TestRunRequest,
        client: SplunkClient,
        actor_username: str,
        actor_role: str,
    ) -> DetectionTestRun:
        test_case = self.get_test_case(test_id)
        if not test_case.is_active:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Test case '{test_id}' is inactive.",
            )

        detection = self.detection_repo.get_by_detection_id(test_case.detection_id)
        if detection is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Detection '{test_case.detection_id}' not found.",
            )

        if request.allow_disabled and actor_role not in ("admin", "detection_engineer"):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Only admins or detection engineers may run tests on disabled detections.",
            )

        earliest = request.earliest_time or test_case.earliest_time
        latest = request.latest_time or test_case.latest_time
        run_id = f"RUN-{uuid.uuid4().hex[:12].upper()}"
        start_mono = time.monotonic()
        executed_at = datetime.now(timezone.utc)

        if detection.status != "enabled" and not request.allow_disabled:
            return self._persist_run(
                run_id=run_id,
                test_case=test_case,
                detection_version=detection.version,
                observed_outcome="unknown",
                run_status="EXECUTION_ERROR",
                actual_behavior=f"Detection '{detection.detection_id}' is '{detection.status}'.",
                failure_reason="Test could not execute because target detection is not enabled.",
                evidence={"detection_status": detection.status},
                matched_count=0,
                duration_ms=round((time.monotonic() - start_mono) * 1000.0, 2),
                latency_seconds=None,
                splunk_sid=None,
                executed_by=actor_username,
                executed_at=executed_at,
                actor_role=actor_role,
            )

        evidence: Dict[str, Any] = {"earliest_time": earliest, "latest_time": latest}
        preflight_warnings: List[str] = []
        inline_earliest_match = re.search(
            r"\bearliest\s*=\s*([^\s|]+)", detection.spl_query, re.I
        )
        inline_earliest_val = inline_earliest_match.group(1) if inline_earliest_match else None
        if inline_earliest_val:
            evidence["inline_earliest_detected"] = inline_earliest_val
            if inline_earliest_val != earliest:
                preflight_warnings.append(
                    f"Detection SPL embeds inline 'earliest={inline_earliest_val}', "
                    f"which overrides requested earliest_time='{earliest}'."
                )

        try:
            # 1. Prerequisite telemetry & field-extraction pre-flight check
            if test_case.prerequisite_spl:
                prereq_res = client.run_search(
                    spl_query=test_case.prerequisite_spl,
                    earliest_time=earliest,
                    latest_time=latest,
                    max_results=50,
                )
                prereq_count = _extract_prereq_count(prereq_res)
                evidence["prerequisite_sid"] = prereq_res.sid
                evidence["prerequisite_event_count"] = prereq_count

                first_prereq = prereq_res.results[0] if prereq_res.results else {}
                field_counts: Dict[str, int] = {}
                if isinstance(first_prereq, dict):
                    for key, label in (
                        ("user_field_count", "user"),
                        ("src_ip_field_count", "src_ip"),
                    ):
                        if key in first_prereq:
                            try:
                                field_counts[label] = int(first_prereq[key])
                            except (TypeError, ValueError):
                                pass
                if field_counts:
                    evidence["prerequisite_field_counts"] = field_counts

                if prereq_count < test_case.min_prerequisite_events:
                    if preflight_warnings:
                        evidence["preflight_warnings"] = preflight_warnings
                    return self._persist_run(
                        run_id=run_id,
                        test_case=test_case,
                        detection_version=detection.version,
                        observed_outcome="unknown",
                        run_status="DATA_UNAVAILABLE",
                        actual_behavior=(
                            f"Prerequisite telemetry returned {prereq_count} event(s); "
                            f"required at least {test_case.min_prerequisite_events}."
                        ),
                        failure_reason=(
                            "Required telemetry data was unavailable in Splunk "
                            "for this test window."
                        ),
                        evidence=evidence,
                        matched_count=0,
                        duration_ms=round((time.monotonic() - start_mono) * 1000.0, 2),
                        latency_seconds=None,
                        splunk_sid=prereq_res.sid,
                        executed_by=actor_username,
                        executed_at=executed_at,
                        actor_role=actor_role,
                    )

                if "user" in field_counts and field_counts["user"] == 0:
                    if preflight_warnings:
                        evidence["preflight_warnings"] = preflight_warnings
                    return self._persist_run(
                        run_id=run_id,
                        test_case=test_case,
                        detection_version=detection.version,
                        observed_outcome="unknown",
                        run_status="DATA_UNAVAILABLE",
                        actual_behavior=(
                            f"Found {prereq_count} raw EventCode=4625 event(s), but the "
                            "required 'user' field extraction returned 0 populated values."
                        ),
                        failure_reason=(
                            "Required 'user' field extraction is missing in Splunk "
                            "(verify Splunk_TA_windows or Account_Name -> user field alias)."
                        ),
                        evidence=evidence,
                        matched_count=0,
                        duration_ms=round((time.monotonic() - start_mono) * 1000.0, 2),
                        latency_seconds=None,
                        splunk_sid=prereq_res.sid,
                        executed_by=actor_username,
                        executed_at=executed_at,
                        actor_role=actor_role,
                    )

                if "src_ip" in field_counts and field_counts["src_ip"] == 0:
                    preflight_warnings.append(
                        "Field 'src_ip' is not extracted on matching EventCode=4625 events; "
                        "SENTINELX-WIN-001 will fall back to source_ip='unknown'."
                    )

            # 2. Execute detection rule against Splunk
            det_res = client.run_search(
                spl_query=detection.spl_query,
                earliest_time=earliest,
                latest_time=latest,
                max_results=100,
            )
            evidence["detection_sid"] = det_res.sid
            evidence["scan_count"] = det_res.scan_count
            evidence["event_count"] = det_res.event_count
            evidence["sample_results"] = det_res.results[:5]
            if preflight_warnings:
                evidence["preflight_warnings"] = preflight_warnings

            eval_status, observed, actual_behavior, failure_reason = evaluate_test_outcome(
                test_case, det_res
            )
            if (
                eval_status == "FAIL"
                and det_res.result_count == 0
                and inline_earliest_val
                and inline_earliest_val != earliest
                and failure_reason
            ):
                failure_reason = (
                    f"{failure_reason} (Note: rule embeds inline 'earliest={inline_earliest_val}' "
                    f"while test ran with earliest_time='{earliest}'.)"
                )
            latency = _compute_latency_seconds(det_res.results, executed_at)

            return self._persist_run(
                run_id=run_id,
                test_case=test_case,
                detection_version=detection.version,
                observed_outcome=observed,
                run_status=eval_status,
                actual_behavior=actual_behavior,
                failure_reason=failure_reason,
                evidence=evidence,
                matched_count=det_res.result_count,
                duration_ms=round((time.monotonic() - start_mono) * 1000.0, 2),
                latency_seconds=latency,
                splunk_sid=det_res.sid,
                executed_by=actor_username,
                executed_at=executed_at,
                actor_role=actor_role,
            )

        except (
            SplunkUnreachableError,
            SplunkAuthError,
            SplunkTLSError,
            SplunkConfigError,
        ) as exc:
            return self._persist_run(
                run_id=run_id,
                test_case=test_case,
                detection_version=detection.version,
                observed_outcome="unknown",
                run_status="SPLUNK_UNREACHABLE",
                actual_behavior=(
                    "Splunk Enterprise could not be reached or rejected authentication."
                ),
                failure_reason=str(exc),
                evidence=evidence,
                matched_count=0,
                duration_ms=round((time.monotonic() - start_mono) * 1000.0, 2),
                latency_seconds=None,
                splunk_sid=None,
                executed_by=actor_username,
                executed_at=executed_at,
                actor_role=actor_role,
            )
        except (SplunkError, ValueError) as exc:
            return self._persist_run(
                run_id=run_id,
                test_case=test_case,
                detection_version=detection.version,
                observed_outcome="unknown",
                run_status="EXECUTION_ERROR",
                actual_behavior="Test execution failed due to query or runtime error.",
                failure_reason=str(exc),
                evidence=evidence,
                matched_count=0,
                duration_ms=round((time.monotonic() - start_mono) * 1000.0, 2),
                latency_seconds=None,
                splunk_sid=None,
                executed_by=actor_username,
                executed_at=executed_at,
                actor_role=actor_role,
            )

    def _persist_run(
        self,
        *,
        run_id: str,
        test_case: DetectionTestCase,
        detection_version: int,
        observed_outcome: str,
        run_status: str,
        actual_behavior: str,
        failure_reason: Optional[str],
        evidence: Dict[str, Any],
        matched_count: int,
        duration_ms: float,
        latency_seconds: Optional[float],
        splunk_sid: Optional[str],
        executed_by: str,
        executed_at: datetime,
        actor_role: str,
    ) -> DetectionTestRun:
        run = DetectionTestRun(
            run_id=run_id,
            test_case_pk=test_case.id,
            test_id=test_case.test_id,
            detection_id=test_case.detection_id,
            detection_version=detection_version,
            test_type=test_case.test_type,
            expected_alert_outcome=test_case.expected_alert_outcome,
            observed_alert_outcome=observed_outcome,
            status=run_status,
            actual_behavior=actual_behavior,
            failure_reason=failure_reason,
            evidence_json=json.dumps(evidence, default=str),
            matched_count=matched_count,
            duration_ms=duration_ms,
            detection_latency_seconds=latency_seconds,
            splunk_sid=splunk_sid,
            executed_by=executed_by,
            executed_at=executed_at,
        )
        saved = self.repo.create_run(run)
        self.audit.record(
            actor_username=executed_by,
            actor_role=actor_role,
            action="validation.run.execute",
            resource_type="detection_test_run",
            resource_id=saved.run_id,
            outcome="success" if saved.status == "PASS" else "failure",
            details={
                "test_id": saved.test_id,
                "detection_id": saved.detection_id,
                "status": saved.status,
                "matched_count": saved.matched_count,
            },
        )
        return saved

    def get_summary(self, detection_id: Optional[str] = None) -> ValidationSummaryResponse:
        cases = self.repo.list_cases(detection_id=detection_id)
        runs = self.repo.list_runs(detection_id=detection_id, limit=1000)

        pass_count = sum(1 for r in runs if r.status == "PASS")
        fail_count = sum(1 for r in runs if r.status == "FAIL")
        data_unavail = sum(1 for r in runs if r.status == "DATA_UNAVAILABLE")
        splunk_unreach = sum(1 for r in runs if r.status == "SPLUNK_UNREACHABLE")
        exec_err = sum(1 for r in runs if r.status == "EXECUTION_ERROR")
        total = len(runs)
        pass_rate = round((pass_count / total) * 100.0, 2) if total > 0 else 0.0

        return ValidationSummaryResponse(
            total_test_cases=len(cases),
            total_runs=total,
            pass_count=pass_count,
            fail_count=fail_count,
            data_unavailable_count=data_unavail,
            splunk_unreachable_count=splunk_unreach,
            execution_error_count=exec_err,
            pass_rate_percent=pass_rate,
        )

    def seed_default_cases(
        self, actor_username: str, actor_role: str
    ) -> SeedDefaultsResponse:
        """Seed canonical validation test cases for synced repository detections."""
        has_win001 = self.detection_repo.get_by_detection_id("SENTINELX-WIN-001") is not None
        has_win002 = self.detection_repo.get_by_detection_id("SENTINELX-WIN-002") is not None
        has_lin001 = self.detection_repo.get_by_detection_id("SENTINELX-LIN-001") is not None
        defaults: List[TestCaseCreate] = []
        if has_win001:
            win001_prereq_spl = (
                'index=* source="WinEventLog:Security" EventCode=4625 '
                "| stats count, count(user) as user_field_count, "
                "count(src_ip) as src_ip_field_count"
            )
            defaults.extend(
                [
                    TestCaseCreate(
                        test_id="TEST-WIN-001-POS",
                        detection_id="SENTINELX-WIN-001",
                        test_type="positive",
                        scenario_description=(
                            "Positive threshold test: 3 or more failed Windows logins "
                            "(Event ID 4625) for the same host, target user, and source IP "
                            "within 5 minutes."
                        ),
                        prerequisites=(
                            "Windows Security Event ID 4625 (>=3 events) with extracted 'user' "
                            "field in last 5m."
                        ),
                        prerequisite_spl=win001_prereq_spl,
                        min_prerequisite_events=3,
                        expected_behavior="Detection returns at least 1 match with severity=high.",
                        expected_alert_outcome="should_trigger",
                        min_matches=1,
                        expected_severity="high",
                        expected_fields=["host", "target_user", "source_ip", "failed_attempts"],
                        earliest_time="-5m",
                        latest_time="now",
                    ),
                    TestCaseCreate(
                        test_id="TEST-WIN-001-NEG",
                        detection_id="SENTINELX-WIN-001",
                        test_type="negative",
                        scenario_description=(
                            "Negative false-positive test: fewer than 3 failed login attempts "
                            "(1-2 events) in 5 minutes must not trigger the brute-force alert."
                        ),
                        prerequisites=(
                            "1 or 2 Windows Event ID 4625 events with extracted 'user' field "
                            "present in last 5m."
                        ),
                        prerequisite_spl=win001_prereq_spl,
                        min_prerequisite_events=1,
                        expected_behavior="Detection returns 0 matching rows.",
                        expected_alert_outcome="should_not_trigger",
                        min_matches=0,
                        max_matches=0,
                        earliest_time="-5m",
                        latest_time="now",
                    ),
                    TestCaseCreate(
                        test_id="TEST-WIN-001-BND",
                        detection_id="SENTINELX-WIN-001",
                        test_type="boundary",
                        scenario_description=(
                            "Boundary test: exact threshold of 3 failed logins within 5 minutes "
                            "triggers."
                        ),
                        prerequisites=(
                            "Exactly 3 Event ID 4625 events with extracted 'user' field "
                            "within 5 minutes."
                        ),
                        prerequisite_spl=win001_prereq_spl,
                        min_prerequisite_events=3,
                        expected_behavior="Detection triggers at failed_attempts >= 3.",
                        expected_alert_outcome="should_trigger",
                        min_matches=1,
                        expected_severity="high",
                        expected_fields=["host", "target_user", "source_ip", "failed_attempts"],
                        earliest_time="-5m",
                        latest_time="now",
                    ),
                ]
            )

        if has_win002:
            defaults.extend(
                [
                    TestCaseCreate(
                        test_id="TEST-WIN-002-POS",
                        detection_id="SENTINELX-WIN-002",
                        test_type="positive",
                        scenario_description=(
                            "Positive test: benign PowerShell -EncodedCommand execution "
                            "captured via Sysmon Event ID 1 or Security Event ID 4688."
                        ),
                        prerequisites="Sysmon 1 or Security 4688 powershell.exe event in Splunk.",
                        prerequisite_spl=(
                            'index=* (EventCode=1 OR EventCode=4688) | stats count'
                        ),
                        min_prerequisite_events=1,
                        expected_behavior="Detection triggers with severity=high.",
                        expected_alert_outcome="should_trigger",
                        min_matches=1,
                        expected_severity="high",
                        expected_fields=["host", "target_user", "cmd"],
                        earliest_time="-15m",
                        latest_time="now",
                    ),
                    TestCaseCreate(
                        test_id="TEST-WIN-002-NEG",
                        detection_id="SENTINELX-WIN-002",
                        test_type="negative",
                        scenario_description=(
                            "Negative test: standard non-encoded PowerShell or non-PowerShell "
                            "process creation must not trigger."
                        ),
                        prerequisites="Process creation telemetry exists without -enc flags.",
                        prerequisite_spl=(
                            'index=* (EventCode=1 OR EventCode=4688) | stats count'
                        ),
                        min_prerequisite_events=1,
                        expected_behavior="Detection returns 0 matching rows.",
                        expected_alert_outcome="should_not_trigger",
                        min_matches=0,
                        max_matches=0,
                        earliest_time="-15m",
                        latest_time="now",
                    ),
                ]
            )

        if has_lin001:
            defaults.extend(
                [
                    TestCaseCreate(
                        test_id="TEST-LIN-001-POS",
                        detection_id="SENTINELX-LIN-001",
                        test_type="positive",
                        scenario_description=(
                            "Positive threshold test: 5 or more failed SSH login attempts "
                            "within 5 minutes."
                        ),
                        prerequisites=">=5 sshd failed login events in /var/log/auth.log.",
                        prerequisite_spl=(
                            'index=* (sourcetype=linux_secure OR source="/var/log/auth.log") '
                            "| stats count"
                        ),
                        min_prerequisite_events=5,
                        expected_behavior="Detection triggers with severity=high.",
                        expected_alert_outcome="should_trigger",
                        min_matches=1,
                        expected_severity="high",
                        expected_fields=["host", "target_user", "source_ip", "failed_attempts"],
                        earliest_time="-15m",
                        latest_time="now",
                    ),
                    TestCaseCreate(
                        test_id="TEST-LIN-001-NEG",
                        detection_id="SENTINELX-LIN-001",
                        test_type="negative",
                        scenario_description=(
                            "Negative test: fewer than 5 failed SSH attempts must not trigger."
                        ),
                        prerequisites="1-4 sshd failed login events present.",
                        prerequisite_spl=(
                            'index=* (sourcetype=linux_secure OR source="/var/log/auth.log") '
                            "| stats count"
                        ),
                        min_prerequisite_events=1,
                        expected_behavior="Detection returns 0 matching rows.",
                        expected_alert_outcome="should_not_trigger",
                        min_matches=0,
                        max_matches=0,
                        earliest_time="-15m",
                        latest_time="now",
                    ),
                ]
            )

        extra_specs = [
            (
                "SENTINELX-WIN-003",
                "TEST-WIN-003-POS",
                "positive",
                "Positive test: local account creation (4720) or group addition (4732/4728).",
                'index=* source="WinEventLog:Security" | stats count',
                "should_trigger",
                1,
                "high",
            ),
            (
                "SENTINELX-WIN-004",
                "TEST-WIN-004-POS",
                "positive",
                "Positive test: Security Event Log cleared (EventCode=1102/104).",
                (
                    'index=* (source="WinEventLog:Security" OR '
                    'source="WinEventLog:System") | stats count'
                ),
                "should_trigger",
                1,
                "critical",
            ),
            (
                "SENTINELX-WIN-005",
                "TEST-WIN-005-POS",
                "positive",
                "Positive test: Scheduled task created via EventCode=4698 or schtasks /create.",
                'index=* (EventCode=4698 OR EventCode=1 OR EventCode=4688) | stats count',
                "should_trigger",
                1,
                "medium",
            ),
            (
                "SENTINELX-WIN-006",
                "TEST-WIN-006-POS",
                "positive",
                "Positive threshold test: >=5 failed RDP Logon Type 10 attempts in 10 minutes.",
                'index=* source="WinEventLog:Security" EventCode=4625 | stats count',
                "should_trigger",
                5,
                "high",
            ),
            (
                "SENTINELX-LIN-002",
                "TEST-LIN-002-POS",
                "positive",
                "Positive threshold test: >=3 sudo authentication failures in 5 minutes.",
                'index=* (sourcetype=linux_secure OR source="/var/log/auth.log") | stats count',
                "should_trigger",
                3,
                "high",
            ),
        ]
        for det_id, t_id, t_type, desc, prereq, outcome, min_p, sev in extra_specs:
            if self.detection_repo.get_by_detection_id(det_id) is None:
                continue
            defaults.append(
                TestCaseCreate(
                    test_id=t_id,
                    detection_id=det_id,
                    test_type=t_type,  # type: ignore[arg-type]
                    scenario_description=desc,
                    prerequisites=f"Telemetry matching {det_id} present in Splunk.",
                    prerequisite_spl=prereq,
                    min_prerequisite_events=min_p,
                    expected_behavior=f"Detection triggers with severity={sev}.",
                    expected_alert_outcome=outcome,  # type: ignore[arg-type]
                    min_matches=1,
                    expected_severity=sev,  # type: ignore[arg-type]
                    earliest_time="-15m",
                    latest_time="now",
                )
            )

        if not defaults:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Sync repository detections before seeding default test cases.",
            )

        created = 0
        skipped = 0
        for item in defaults:
            if self.repo.get_case_by_test_id(item.test_id) is not None:
                skipped += 1
                continue
            self.create_test_case(item, actor_username=actor_username, actor_role=actor_role)
            created += 1

        return SeedDefaultsResponse(created=created, skipped=skipped)

    def render_run_markdown(self, run_id: str) -> str:
        """Render a human-readable Markdown validation report for a test run."""
        run = self.get_test_run(run_id)
        latency_str = (
            str(run.detection_latency_seconds)
            if run.detection_latency_seconds is not None
            else "N/A"
        )
        return "\n".join(
            [
                f"# SentinelX Validation Report — {run.run_id}",
                "",
                f"- **Test ID:** `{run.test_id}`",
                f"- **Detection ID:** `{run.detection_id}` (v{run.detection_version})",
                f"- **Test Type:** `{run.test_type}`",
                f"- **Status:** **{run.status}**",
                f"- **Expected Outcome:** `{run.expected_alert_outcome}`",
                f"- **Observed Outcome:** `{run.observed_alert_outcome}`",
                f"- **Matched Results:** {run.matched_count}",
                f"- **Duration:** {run.duration_ms} ms",
                f"- **Detection Latency:** {latency_str} s",
                f"- **Splunk SID:** `{run.splunk_sid or 'N/A'}`",
                f"- **Executed By:** `{run.executed_by}` at `{run.executed_at.isoformat()}`",
                "",
                "## Actual Behavior",
                run.actual_behavior,
                "",
                "## Failure Reason",
                run.failure_reason or "None",
                "",
                "## Evidence (JSON)",
                "```json",
                json.dumps(json.loads(run.evidence_json or "{}"), indent=2),
                "```",
            ]
        )
