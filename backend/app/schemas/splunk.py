"""Pydantic schemas for Splunk integration health, search runs, events, and alerts."""

from __future__ import annotations

from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, Field

SplunkHealthStatus = Literal[
    "connected",
    "unreachable",
    "auth_failed",
    "tls_error",
    "misconfigured",
    "timeout",
    "error",
]


class SplunkHealthResponse(BaseModel):
    status: SplunkHealthStatus
    configured: bool
    base_url: str
    verify_tls: bool
    default_index: str
    splunk_version: Optional[str] = None
    server_name: Optional[str] = None
    index_accessible: Optional[bool] = None
    latency_ms: Optional[float] = None
    message: str


class SplunkDetectionRunRequest(BaseModel):
    earliest_time: str = Field(default="-15m", min_length=2, max_length=64)
    latest_time: str = Field(default="now", min_length=1, max_length=64)
    max_results: int = Field(default=100, ge=1, le=1000)
    allow_disabled: bool = False


class SplunkSearchExecutionResponse(BaseModel):
    detection_id: Optional[str] = None
    sid: str
    result_count: int
    scan_count: int
    event_count: int
    run_duration_seconds: float
    results: List[Dict[str, Any]]


class SplunkFiredAlertResponse(BaseModel):
    alert_name: str
    triggered_time: Optional[str] = None
    severity: Optional[Any] = None
    triggered_alerts: Optional[Any] = None
    savedsearch_name: Optional[str] = None
    sid: Optional[str] = None


class SplunkAlertsListResponse(BaseModel):
    count: int
    alerts: List[SplunkFiredAlertResponse]


class SplunkIndexInfo(BaseModel):
    name: str
    total_event_count: int
    disabled: bool


class SplunkIndexesResponse(BaseModel):
    count: int
    indexes: List[SplunkIndexInfo]
