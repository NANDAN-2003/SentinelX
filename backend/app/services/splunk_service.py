"""Business logic for Splunk connectivity health, approved search runs, events, and alerts."""

from __future__ import annotations

import re
from typing import Dict, List, Optional

from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.integrations.splunk.client import SplunkClient, sanitize_base_url
from app.integrations.splunk.exceptions import (
    SplunkAuthError,
    SplunkConfigError,
    SplunkError,
    SplunkQueryError,
    SplunkTimeoutError,
    SplunkTLSError,
    SplunkUnreachableError,
)
from app.integrations.splunk.spl_guard import (
    build_safe_event_search,
    check_spl_safety,
    validate_time_spec,
)
from app.repositories.detection_repo import DetectionRepository
from app.schemas.splunk import (
    SplunkAlertsListResponse,
    SplunkDetectionRunRequest,
    SplunkFiredAlertResponse,
    SplunkHealthResponse,
    SplunkIndexesResponse,
    SplunkIndexInfo,
    SplunkPreflightCheckItem,
    SplunkPreflightResponse,
    SplunkSearchExecutionResponse,
)
from app.services.audit_service import AuditService


def _safe_int(value: object, default: int = 0) -> int:
    try:
        return int(str(value))
    except (TypeError, ValueError):
        return default


def _map_splunk_http_error(exc: SplunkError) -> HTTPException:
    if isinstance(exc, SplunkQueryError):
        return HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    if isinstance(exc, (SplunkAuthError, SplunkTLSError)):
        return HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc))
    if isinstance(exc, (SplunkUnreachableError, SplunkConfigError)):
        return HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc))
    if isinstance(exc, SplunkTimeoutError):
        return HTTPException(status_code=status.HTTP_504_GATEWAY_TIMEOUT, detail=str(exc))
    return HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc))


class SplunkService:
    """Orchestrates Splunk health checks, approved detection runs, event queries, and alerts."""

    def __init__(self, db: Session, settings: Settings, client: SplunkClient) -> None:
        self.db = db
        self.settings = settings
        self.client = client
        self.detection_repo = DetectionRepository(db)
        self.audit = AuditService(db)

    def get_health(self) -> SplunkHealthResponse:
        try:
            safe_url = sanitize_base_url(self.settings.splunk_base_url)
        except SplunkConfigError as exc:
            return SplunkHealthResponse(
                status="misconfigured",
                configured=False,
                base_url="",
                verify_tls=self.settings.splunk_verify_tls,
                default_index=self.settings.splunk_default_index,
                message=str(exc),
            )

        try:
            info = self.client.check_health()
            return SplunkHealthResponse(
                status="connected",
                configured=True,
                base_url=safe_url,
                verify_tls=self.settings.splunk_verify_tls,
                default_index=self.settings.splunk_default_index,
                splunk_version=info.version,
                server_name=info.server_name,
                index_accessible=info.index_accessible,
                latency_ms=info.latency_ms,
                message="Connected to Splunk Enterprise REST API.",
            )
        except SplunkError as exc:
            configured = not isinstance(exc, SplunkConfigError)
            return SplunkHealthResponse(
                status=exc.error_code,  # type: ignore[arg-type]
                configured=configured,
                base_url=safe_url,
                verify_tls=self.settings.splunk_verify_tls,
                default_index=self.settings.splunk_default_index,
                message=str(exc),
            )

    def run_approved_detection(
        self,
        detection_id: str,
        request: SplunkDetectionRunRequest,
        actor_username: str,
        actor_role: str,
    ) -> SplunkSearchExecutionResponse:
        detection = self.detection_repo.get_by_detection_id(detection_id)
        if detection is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Detection '{detection_id}' not found.",
            )

        if detection.status != "enabled":
            if not request.allow_disabled:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail=(
                        f"Detection '{detection_id}' has status '{detection.status}'. "
                        "Enable it or pass allow_disabled=true as an engineer/admin."
                    ),
                )
            if actor_role not in ("admin", "detection_engineer"):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Only admins or detection engineers may run disabled detections.",
                )

        try:
            result = self.client.run_search(
                spl_query=detection.spl_query,
                earliest_time=request.earliest_time,
                latest_time=request.latest_time,
                max_results=request.max_results,
            )
        except ValueError as exc:
            self.audit.record(
                actor_username=actor_username,
                actor_role=actor_role,
                action="splunk.detection.run",
                resource_type="detection",
                resource_id=detection_id,
                outcome="failure",
                details={"reason": str(exc)},
            )
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        except SplunkError as exc:
            self.audit.record(
                actor_username=actor_username,
                actor_role=actor_role,
                action="splunk.detection.run",
                resource_type="detection",
                resource_id=detection_id,
                outcome="failure",
                details={"error_code": exc.error_code},
            )
            raise _map_splunk_http_error(exc) from exc

        run_warnings: List[str] = []
        if re.search(r"\bindex\s*=\s*\*", detection.spl_query, re.IGNORECASE):
            run_warnings.append(
                "Rule uses 'index=*'; scoping to a dedicated index improves search performance."
            )
        inline_earliest_match = re.search(
            r"\bearliest\s*=\s*([^\s|]+)", detection.spl_query, re.IGNORECASE
        )
        if inline_earliest_match:
            inline_earliest = inline_earliest_match.group(1)
            if inline_earliest != request.earliest_time:
                run_warnings.append(
                    f"Rule SPL specifies inline 'earliest={inline_earliest}', "
                    f"which overrides requested earliest_time='{request.earliest_time}'."
                )

        self.audit.record(
            actor_username=actor_username,
            actor_role=actor_role,
            action="splunk.detection.run",
            resource_type="detection",
            resource_id=detection_id,
            outcome="success",
            details={"sid": result.sid, "result_count": result.result_count},
        )
        return SplunkSearchExecutionResponse(
            detection_id=detection_id,
            sid=result.sid,
            result_count=result.result_count,
            scan_count=result.scan_count,
            event_count=result.event_count,
            run_duration_seconds=result.run_duration_seconds,
            results=result.results,
            warnings=run_warnings,
        )

    def preflight_detection(
        self,
        detection_id: str,
        earliest_time: str = "-15m",
        latest_time: str = "now",
        actor_username: str = "system",
        actor_role: str = "system",
    ) -> SplunkPreflightResponse:
        """Run Splunk connectivity, SPL window, telemetry, and field pre-flight checks."""
        detection = self.detection_repo.get_by_detection_id(detection_id)
        if detection is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Detection '{detection_id}' not found.",
            )

        try:
            earliest = validate_time_spec(earliest_time, "earliest_time")
            latest = validate_time_spec(latest_time, "latest_time")
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

        checks: List[SplunkPreflightCheckItem] = []
        warnings: List[str] = []
        recommendations: List[str] = []

        spl_errors = check_spl_safety(detection.spl_query)
        if spl_errors:
            checks.append(
                SplunkPreflightCheckItem(
                    name="spl_safety",
                    status="fail",
                    detail="; ".join(spl_errors),
                )
            )
        else:
            checks.append(
                SplunkPreflightCheckItem(
                    name="spl_safety",
                    status="pass",
                    detail="Detection SPL passed safety validation.",
                )
            )

        inline_earliest_match = re.search(
            r"\bearliest\s*=\s*([^\s|]+)", detection.spl_query, re.IGNORECASE
        )
        inline_earliest = inline_earliest_match.group(1) if inline_earliest_match else None
        if inline_earliest:
            if inline_earliest != earliest:
                msg = (
                    f"Detection SPL embeds inline 'earliest={inline_earliest}', which overrides "
                    f"requested window earliest_time='{earliest}'."
                )
                checks.append(
                    SplunkPreflightCheckItem(name="time_window", status="warn", detail=msg)
                )
                warnings.append(msg)
                recommendations.append(
                    f"Generate or replay events within '{inline_earliest}' or set "
                    f"earliest_time='{inline_earliest}' when validating {detection.detection_id}."
                )
            else:
                checks.append(
                    SplunkPreflightCheckItem(
                        name="time_window",
                        status="pass",
                        detail=f"Requested earliest_time='{earliest}' matches inline earliest.",
                    )
                )

        if re.search(r"\bindex\s*=\s*\*", detection.spl_query, re.IGNORECASE):
            idx_msg = "SPL uses 'index=*'; scoping to a dedicated index improves search speed."
            checks.append(
                SplunkPreflightCheckItem(name="index_scope", status="warn", detail=idx_msg)
            )
            warnings.append(idx_msg)

        health = self.get_health()
        if health.status != "connected":
            checks.append(
                SplunkPreflightCheckItem(
                    name="splunk_connectivity",
                    status="fail",
                    detail=health.message,
                )
            )
            self.audit.record(
                actor_username=actor_username,
                actor_role=actor_role,
                action="splunk.detection.preflight",
                resource_type="detection",
                resource_id=detection_id,
                outcome="failure",
                details={"status": "splunk_unreachable", "health_status": health.status},
            )
            return SplunkPreflightResponse(
                detection_id=detection_id,
                status="splunk_unreachable",
                splunk_connected=False,
                telemetry_present=False,
                event_count=0,
                inline_earliest=inline_earliest,
                checks=checks,
                warnings=warnings,
                recommendations=recommendations,
            )

        checks.append(
            SplunkPreflightCheckItem(
                name="splunk_connectivity",
                status="pass",
                detail=f"Connected to Splunk {health.splunk_version or ''} ({health.base_url}).",
            )
        )

        event_count = 0
        telemetry_present = False
        try:
            if detection.detection_id == "SENTINELX-WIN-001":
                preflight_spl = (
                    'search index=* source="WinEventLog:Security" EventCode=4625 '
                    "| stats count as event_count, count(user) as user_count, "
                    "count(Account_Name) as account_name_count, "
                    "count(src_ip) as src_ip_count, "
                    "count(Source_Network_Address) as source_network_address_count, "
                    "dc(host) as host_count"
                )
                res = self.client.run_search(
                    spl_query=preflight_spl,
                    earliest_time=earliest,
                    latest_time=latest,
                    max_results=10,
                )
                row: Dict[str, object] = res.results[0] if res.results else {}
                event_count = _safe_int(row.get("event_count"), res.result_count)
                user_count = _safe_int(row.get("user_count"), 0)
                acct_count = _safe_int(row.get("account_name_count"), 0)
                src_ip_count = _safe_int(row.get("src_ip_count"), 0)
                src_addr_count = _safe_int(row.get("source_network_address_count"), 0)
                host_count = _safe_int(row.get("host_count"), 0)
                telemetry_present = event_count > 0

                if event_count == 0:
                    checks.append(
                        SplunkPreflightCheckItem(
                            name="telemetry_presence",
                            status="fail",
                            detail=(
                                "No WinEventLog:Security EventCode=4625 events found in "
                                f"{earliest}..{latest}."
                            ),
                        )
                    )
                    recommendations.append(
                        "Verify Windows Security log forwarding (Splunk Universal Forwarder) "
                        "or run simulation SIM-WIN-4625 before validating SENTINELX-WIN-001."
                    )
                elif event_count < 3:
                    checks.append(
                        SplunkPreflightCheckItem(
                            name="telemetry_presence",
                            status="warn",
                            detail=(
                                f"Found {event_count} EventCode=4625 event(s) across {host_count} "
                                "host(s); positive brute-force threshold requires >=3 within 5m."
                            ),
                        )
                    )
                    warnings.append(
                        f"Only {event_count} EventCode=4625 event(s) present (< 3 threshold)."
                    )
                else:
                    checks.append(
                        SplunkPreflightCheckItem(
                            name="telemetry_presence",
                            status="pass",
                            detail=(
                                f"Found {event_count} EventCode=4625 event(s) across "
                                f"{host_count} host(s)."
                            ),
                        )
                    )

                if event_count > 0:
                    if user_count > 0:
                        checks.append(
                            SplunkPreflightCheckItem(
                                name="field_extraction_user",
                                status="pass",
                                detail=(
                                    f"Required 'user' field extracted on {user_count}/"
                                    f"{event_count} event(s)."
                                ),
                            )
                        )
                    else:
                        detail = (
                            "Required 'user' field is missing on EventCode=4625 events; "
                            "SENTINELX-WIN-001 needs 'user' for target_user grouping."
                        )
                        if acct_count > 0:
                            detail += (
                                f" (Raw 'Account_Name' is present on {acct_count} event(s) — "
                                "check Splunk_TA_windows field extractions/aliases.)"
                            )
                        checks.append(
                            SplunkPreflightCheckItem(
                                name="field_extraction_user",
                                status="fail",
                                detail=detail,
                            )
                        )
                        recommendations.append(
                            "Ensure Splunk_TA_windows (or a field alias from Account_Name to "
                            "user) is enabled for WinEventLog:Security."
                        )

                    if src_ip_count > 0:
                        checks.append(
                            SplunkPreflightCheckItem(
                                name="field_extraction_src_ip",
                                status="pass",
                                detail=(
                                    f"Field 'src_ip' extracted on {src_ip_count}/"
                                    f"{event_count} event(s)."
                                ),
                            )
                        )
                    else:
                        ip_msg = (
                            "Field 'src_ip' is not extracted on EventCode=4625 events; "
                            "SENTINELX-WIN-001 will fall back to source_ip='unknown'."
                        )
                        if src_addr_count > 0:
                            ip_msg += (
                                f" (Source_Network_Address is present on {src_addr_count} "
                                "event(s).)"
                            )
                        checks.append(
                            SplunkPreflightCheckItem(
                                name="field_extraction_src_ip",
                                status="warn",
                                detail=ip_msg,
                            )
                        )
                        warnings.append(ip_msg)
            else:
                base_clause = detection.spl_query.split("|", 1)[0].strip()
                base_clause = re.sub(
                    r"\s*\bearliest\s*=\s*[^\s|]+", "", base_clause, flags=re.IGNORECASE
                ).strip()
                base_clause = re.sub(
                    r"\s*\blatest\s*=\s*[^\s|]+", "", base_clause, flags=re.IGNORECASE
                ).strip()
                preflight_spl = f"{base_clause} | stats count as event_count"
                res = self.client.run_search(
                    spl_query=preflight_spl,
                    earliest_time=earliest,
                    latest_time=latest,
                    max_results=10,
                )
                row = res.results[0] if res.results else {}
                event_count = _safe_int(row.get("event_count"), res.result_count)
                telemetry_present = event_count > 0
                checks.append(
                    SplunkPreflightCheckItem(
                        name="telemetry_presence",
                        status="pass" if telemetry_present else "fail",
                        detail=(
                            f"Found {event_count} matching base event(s) in {earliest}..{latest}."
                            if telemetry_present
                            else f"No base telemetry matched in {earliest}..{latest}."
                        ),
                    )
                )
        except SplunkError as exc:
            checks.append(
                SplunkPreflightCheckItem(
                    name="telemetry_presence",
                    status="fail",
                    detail=f"Pre-flight search failed: {exc}",
                )
            )
            overall = "splunk_unreachable" if isinstance(
                exc, (SplunkUnreachableError, SplunkAuthError, SplunkTLSError, SplunkConfigError)
            ) else "not_ready"
            self.audit.record(
                actor_username=actor_username,
                actor_role=actor_role,
                action="splunk.detection.preflight",
                resource_type="detection",
                resource_id=detection_id,
                outcome="failure",
                details={"status": overall, "error": str(exc)},
            )
            return SplunkPreflightResponse(
                detection_id=detection_id,
                status=overall,  # type: ignore[arg-type]
                splunk_connected=overall != "splunk_unreachable",
                telemetry_present=False,
                event_count=0,
                inline_earliest=inline_earliest,
                checks=checks,
                warnings=warnings,
                recommendations=recommendations,
            )

        has_fail = any(c.status == "fail" for c in checks)
        has_warn = any(c.status == "warn" for c in checks)
        overall_status = "not_ready" if has_fail else ("warnings" if has_warn else "ready")

        self.audit.record(
            actor_username=actor_username,
            actor_role=actor_role,
            action="splunk.detection.preflight",
            resource_type="detection",
            resource_id=detection_id,
            outcome="success" if overall_status != "not_ready" else "failure",
            details={"status": overall_status, "event_count": event_count},
        )
        return SplunkPreflightResponse(
            detection_id=detection_id,
            status=overall_status,  # type: ignore[arg-type]
            splunk_connected=True,
            telemetry_present=telemetry_present,
            event_count=event_count,
            inline_earliest=inline_earliest,
            checks=checks,
            warnings=warnings,
            recommendations=recommendations,
        )

    def search_security_events(
        self,
        index_name: Optional[str],
        event_code: Optional[str],
        host: Optional[str],
        user: Optional[str],
        source_ip: Optional[str],
        earliest_time: str,
        latest_time: str,
        limit: int,
        actor_username: str,
        actor_role: str,
        source: Optional[str] = None,
        keyword: Optional[str] = None,
    ) -> SplunkSearchExecutionResponse:
        target_index = (index_name or self.settings.splunk_default_index).strip()
        try:
            spl_query = build_safe_event_search(
                index_name=target_index,
                event_code=event_code,
                host=host,
                user=user,
                source_ip=source_ip,
                source=source,
                keyword=keyword,
            )
            result = self.client.run_search(
                spl_query=spl_query,
                earliest_time=earliest_time,
                latest_time=latest_time,
                max_results=limit,
            )
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        except SplunkError as exc:
            raise _map_splunk_http_error(exc) from exc

        self.audit.record(
            actor_username=actor_username,
            actor_role=actor_role,
            action="splunk.events.search",
            resource_type="splunk_index",
            resource_id=target_index,
            outcome="success",
            details={"sid": result.sid, "result_count": result.result_count},
        )
        return SplunkSearchExecutionResponse(
            detection_id=None,
            sid=result.sid,
            result_count=result.result_count,
            scan_count=result.scan_count,
            event_count=result.event_count,
            run_duration_seconds=result.run_duration_seconds,
            results=result.results,
        )

    def list_triggered_alerts(self, limit: int = 50) -> SplunkAlertsListResponse:
        try:
            raw_alerts = self.client.get_triggered_alerts(limit=limit)
        except SplunkError as exc:
            raise _map_splunk_http_error(exc) from exc

        items = [SplunkFiredAlertResponse(**item) for item in raw_alerts]
        return SplunkAlertsListResponse(count=len(items), alerts=items)

    def list_indexes(self, include_internal: bool = False) -> SplunkIndexesResponse:
        try:
            raw = self.client.list_indexes(include_internal=include_internal)
        except SplunkError as exc:
            raise _map_splunk_http_error(exc) from exc
        items = [SplunkIndexInfo(**item) for item in raw]
        return SplunkIndexesResponse(count=len(items), indexes=items)
