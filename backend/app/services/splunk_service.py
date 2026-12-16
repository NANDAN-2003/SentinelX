"""Business logic for Splunk connectivity health, approved search runs, events, and alerts."""

from __future__ import annotations

from typing import Optional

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
from app.integrations.splunk.spl_guard import build_safe_event_search
from app.repositories.detection_repo import DetectionRepository
from app.schemas.splunk import (
    SplunkAlertsListResponse,
    SplunkDetectionRunRequest,
    SplunkFiredAlertResponse,
    SplunkHealthResponse,
    SplunkIndexesResponse,
    SplunkIndexInfo,
    SplunkSearchExecutionResponse,
)
from app.services.audit_service import AuditService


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
