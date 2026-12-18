"""Splunk Enterprise REST API (:8089) client using httpx."""

from __future__ import annotations

import ssl
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Union
from urllib.parse import urlparse, urlunparse

import httpx

from app.core.config import BACKEND_DIR, REPO_ROOT, Settings
from app.integrations.splunk.exceptions import (
    SplunkAuthError,
    SplunkConfigError,
    SplunkError,
    SplunkQueryError,
    SplunkTimeoutError,
    SplunkTLSError,
    SplunkUnreachableError,
)
from app.integrations.splunk.spl_guard import prepare_spl_for_search_job, validate_time_spec


@dataclass
class SplunkServerInfo:
    """Safe metadata returned by Splunk /services/server/info."""

    version: Optional[str]
    server_name: Optional[str]
    index_accessible: Optional[bool]
    latency_ms: float


@dataclass
class SplunkSearchResult:
    """Structured result from an executed Splunk search job."""

    sid: str
    results: List[Dict[str, Any]]
    result_count: int
    scan_count: int
    event_count: int
    run_duration_seconds: float


def sanitize_base_url(raw_url: str) -> str:
    """Strip any embedded userinfo and trailing slashes from a Splunk URL."""
    parsed = urlparse((raw_url or "").strip())
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise SplunkConfigError("SPLUNK_BASE_URL must be a valid http(s) URL.")
    netloc = parsed.hostname
    if parsed.port:
        netloc = f"{netloc}:{parsed.port}"
    return urlunparse((parsed.scheme, netloc, parsed.path.rstrip("/"), "", "", ""))


def resolve_ssl_verify_option(
    verify_tls: bool,
    check_hostname: bool,
    ca_bundle: str,
    bundle_label: str = "SPLUNK_CA_BUNDLE",
) -> Union[bool, ssl.SSLContext]:
    """Build TLS verification flag or SSLContext with optional CA bundle and hostname check."""
    if not verify_tls:
        return False
    cleaned = (ca_bundle or "").strip()
    if cleaned:
        ca_path = Path(cleaned)
        if not ca_path.is_absolute():
            for candidate in (ca_path, BACKEND_DIR / ca_path, REPO_ROOT / ca_path):
                try:
                    if candidate.is_file():
                        ca_path = candidate.resolve()
                        break
                except OSError:
                    continue
        try:
            exists = ca_path.is_file()
        except OSError as exc:
            raise SplunkConfigError(f"Cannot access configured {bundle_label}: {exc}") from exc
        if not exists:
            raise SplunkConfigError(f"Configured {bundle_label} file does not exist.")
        try:
            ctx = ssl.create_default_context(cafile=str(ca_path))
            if not check_hostname:
                ctx.check_hostname = False
            return ctx
        except (ssl.SSLError, OSError, ValueError) as exc:
            raise SplunkTLSError(
                f"Failed to load {bundle_label} certificate: {exc}"
            ) from exc
    if not check_hostname:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        return ctx
    return True


class SplunkClient:
    """Modular synchronous client for Splunk Enterprise REST API."""

    def __init__(
        self,
        settings: Settings,
        transport: Optional[httpx.BaseTransport] = None,
        poll_interval_seconds: float = 0.25,
    ) -> None:
        self.settings = settings
        self.transport = transport
        self.poll_interval_seconds = poll_interval_seconds

    @property
    def sanitized_url(self) -> str:
        return sanitize_base_url(self.settings.splunk_base_url)

    def _resolve_verify_option(self) -> Union[bool, ssl.SSLContext]:
        return resolve_ssl_verify_option(
            verify_tls=self.settings.splunk_verify_tls,
            check_hostname=self.settings.splunk_tls_check_hostname,
            ca_bundle=self.settings.splunk_ca_bundle,
            bundle_label="SPLUNK_CA_BUNDLE",
        )

    def _build_client(self) -> httpx.Client:
        base_url = self.sanitized_url
        auth_method = (self.settings.splunk_auth_method or "token").strip().lower()
        headers: Dict[str, str] = {"Accept": "application/json"}
        auth: Optional[httpx.BasicAuth] = None

        if auth_method == "token":
            token = (self.settings.splunk_token or "").strip()
            if not token:
                raise SplunkConfigError(
                    "SPLUNK_TOKEN is required when SPLUNK_AUTH_METHOD=token."
                )
            headers["Authorization"] = f"Bearer {token}"
        elif auth_method == "basic":
            username = (self.settings.splunk_username or "").strip()
            password = self.settings.splunk_password or ""
            if not username or not password:
                raise SplunkConfigError(
                    "SPLUNK_USERNAME and SPLUNK_PASSWORD are required for basic auth."
                )
            auth = httpx.BasicAuth(username=username, password=password)
        else:
            raise SplunkConfigError(
                f"Unsupported SPLUNK_AUTH_METHOD '{self.settings.splunk_auth_method}'."
            )

        verify = self._resolve_verify_option()
        timeout = httpx.Timeout(float(self.settings.splunk_request_timeout_seconds))
        kwargs: Dict[str, Any] = {
            "base_url": base_url,
            "headers": headers,
            "auth": auth,
            "verify": verify,
            "timeout": timeout,
        }
        if self.transport is not None:
            kwargs["transport"] = self.transport
        try:
            return httpx.Client(**kwargs)
        except ssl.SSLError as exc:
            raise SplunkTLSError(
                f"Failed to initialize TLS context (check SPLUNK_CA_BUNDLE): {exc}"
            ) from exc
        except (OSError, ValueError) as exc:
            raise SplunkConfigError(f"Invalid Splunk HTTP client configuration: {exc}") from exc

    def _request(
        self,
        client: httpx.Client,
        method: str,
        path: str,
        params: Optional[Dict[str, Any]] = None,
        data: Optional[Dict[str, Any]] = None,
    ) -> httpx.Response:
        try:
            response = client.request(method, path, params=params, data=data)
        except httpx.TimeoutException as exc:
            raise SplunkTimeoutError(
                "Timed out waiting for response from Splunk Enterprise."
            ) from exc
        except httpx.ConnectError as exc:
            cause = exc.__cause__
            err_text = f"{cause} {exc}".lower()
            if isinstance(cause, ssl.SSLError) or "ssl" in err_text or "certificate" in err_text:
                if "hostname mismatch" in err_text:
                    raise SplunkTLSError(
                        "TLS certificate verification failed connecting to Splunk "
                        "(hostname mismatch; if using Splunk's default SplunkServerDefaultCert "
                        "on localhost, set SPLUNK_TLS_CHECK_HOSTNAME=false alongside "
                        "SPLUNK_CA_BUNDLE)."
                    ) from exc
                raise SplunkTLSError(
                    "TLS certificate verification failed connecting to Splunk."
                ) from exc
            raise SplunkUnreachableError(
                f"Unable to connect to Splunk at {self.sanitized_url}."
            ) from exc
        except httpx.HTTPError as exc:
            if "SSL" in str(exc) or "CERTIFICATE" in str(exc):
                raise SplunkTLSError(
                    "TLS certificate verification failed connecting to Splunk."
                ) from exc
            raise SplunkUnreachableError(f"Splunk HTTP transport error: {exc}") from exc
        except ssl.SSLError as exc:
            raise SplunkTLSError(
                "TLS certificate verification failed connecting to Splunk."
            ) from exc

        if response.status_code in (401, 403):
            raise SplunkAuthError(
                f"Splunk authentication or authorization failed (HTTP {response.status_code})."
            )
        if response.status_code == 400:
            msg = self._extract_splunk_message(response) or "Malformed Splunk search or request."
            raise SplunkQueryError(msg)
        if response.status_code >= 500:
            raise SplunkError(f"Splunk returned server error HTTP {response.status_code}.")
        return response

    @staticmethod
    def _extract_splunk_message(response: httpx.Response) -> str:
        try:
            body = response.json()
            messages = body.get("messages") or []
            if messages and isinstance(messages, list):
                texts = [str(m.get("text", "")).strip() for m in messages if isinstance(m, dict)]
                joined = "; ".join(t for t in texts if t)
                if joined:
                    return joined
        except Exception:
            pass
        return ""

    @staticmethod
    def _parse_json(response: httpx.Response, endpoint_label: str) -> Dict[str, Any]:
        try:
            data = response.json()
        except ValueError as exc:
            raise SplunkError(
                f"Splunk returned a non-JSON response from {endpoint_label}. "
                "Verify SPLUNK_BASE_URL points to Splunk REST (:8089), not Splunk Web (:8000)."
            ) from exc
        if not isinstance(data, dict):
            raise SplunkError(f"Unexpected JSON structure from Splunk {endpoint_label}.")
        return data

    def check_health(self) -> SplunkServerInfo:
        """Verify Splunk REST connectivity, authentication, and default index access."""
        start = time.monotonic()
        with self._build_client() as client:
            resp = self._request(
                client,
                "GET",
                "/services/server/info",
                params={"output_mode": "json"},
            )
            if resp.status_code != 200:
                raise SplunkError(
                    f"Unexpected HTTP {resp.status_code} from Splunk /services/server/info. "
                    "Verify SPLUNK_BASE_URL points to Splunk REST (:8089), not Splunk Web (:8000)."
                )

            payload = self._parse_json(resp, "/services/server/info")
            entry = (payload.get("entry") or [{}])[0]
            content = entry.get("content") or {}
            version = content.get("version")
            server_name = content.get("serverName") or entry.get("name")

            index_accessible: Optional[bool] = None
            default_index = (self.settings.splunk_default_index or "").strip()
            if default_index:
                idx_resp = self._request(
                    client,
                    "GET",
                    f"/services/data/indexes/{default_index}",
                    params={"output_mode": "json"},
                )
                index_accessible = idx_resp.status_code == 200

        latency_ms = round((time.monotonic() - start) * 1000.0, 2)
        return SplunkServerInfo(
            version=str(version) if version else None,
            server_name=str(server_name) if server_name else None,
            index_accessible=index_accessible,
            latency_ms=latency_ms,
        )

    def run_search(
        self,
        spl_query: str,
        earliest_time: str = "-15m",
        latest_time: str = "now",
        max_results: int = 100,
    ) -> SplunkSearchResult:
        """Execute a validated SPL search job and return structured results."""
        prepared_spl = prepare_spl_for_search_job(spl_query)
        earliest = validate_time_spec(earliest_time, "earliest_time")
        latest = validate_time_spec(latest_time, "latest_time")
        bounded_count = max(1, min(int(max_results), 1000))

        start = time.monotonic()
        with self._build_client() as client:
            create_resp = self._request(
                client,
                "POST",
                "/services/search/jobs",
                data={
                    "search": prepared_spl,
                    "earliest_time": earliest,
                    "latest_time": latest,
                    "output_mode": "json",
                },
            )
            if create_resp.status_code not in (200, 201):
                raise SplunkQueryError(
                    self._extract_splunk_message(create_resp)
                    or f"Failed to create search job (HTTP {create_resp.status_code})."
                )
            sid = str(create_resp.json().get("sid") or "").strip()
            if not sid:
                raise SplunkQueryError("Splunk did not return a search job SID.")

            deadline = start + float(self.settings.splunk_request_timeout_seconds)
            scan_count = 0
            event_count = 0
            result_count = 0
            run_duration = 0.0

            while True:
                status_resp = self._request(
                    client,
                    "GET",
                    f"/services/search/jobs/{sid}",
                    params={"output_mode": "json"},
                )
                entry = (status_resp.json().get("entry") or [{}])[0]
                content = entry.get("content") or {}

                if content.get("isFailed"):
                    msg = self._extract_splunk_message(status_resp) or "Splunk search job failed."
                    raise SplunkQueryError(msg)

                if content.get("isDone"):
                    scan_count = int(content.get("scanCount") or 0)
                    event_count = int(content.get("eventCount") or 0)
                    result_count = int(content.get("resultCount") or 0)
                    run_duration = float(content.get("runDuration") or 0.0)
                    break

                if time.monotonic() >= deadline:
                    raise SplunkTimeoutError(
                        f"Splunk search job '{sid}' did not complete within timeout."
                    )
                if self.poll_interval_seconds > 0:
                    time.sleep(self.poll_interval_seconds)

            results_resp = self._request(
                client,
                "GET",
                f"/services/search/jobs/{sid}/results",
                params={"output_mode": "json", "count": bounded_count},
            )
            results_payload = results_resp.json()
            rows = list(results_payload.get("results") or [])

        return SplunkSearchResult(
            sid=sid,
            results=rows,
            result_count=result_count or len(rows),
            scan_count=scan_count,
            event_count=event_count,
            run_duration_seconds=run_duration or round(time.monotonic() - start, 3),
        )

    def get_triggered_alerts(self, limit: int = 50) -> List[Dict[str, Any]]:
        """Retrieve available fired alerts from Splunk REST API."""
        bounded_limit = max(1, min(int(limit), 200))
        with self._build_client() as client:
            resp = self._request(
                client,
                "GET",
                "/services/alerts/fired_alerts",
                params={"output_mode": "json", "count": bounded_limit},
            )
            if resp.status_code == 404:
                return []
            if resp.status_code != 200:
                raise SplunkError(
                    f"Unexpected HTTP {resp.status_code} retrieving Splunk fired alerts."
                )
            payload = resp.json()
            entries = payload.get("entry") or []
            alerts: List[Dict[str, Any]] = []
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                content = entry.get("content") or {}
                alerts.append(
                    {
                        "alert_name": str(entry.get("name") or ""),
                        "triggered_time": content.get("trigger_time_rendered")
                        or entry.get("updated"),
                        "severity": content.get("severity"),
                        "triggered_alerts": content.get("triggered_alerts"),
                        "savedsearch_name": content.get("savedsearch_name") or entry.get("name"),
                        "sid": content.get("sid"),
                    }
                )
            return alerts

    def list_indexes(self, include_internal: bool = False) -> List[Dict[str, Any]]:
        """Retrieve available Splunk indexes and their event counts."""
        with self._build_client() as client:
            resp = self._request(
                client,
                "GET",
                "/services/data/indexes",
                params={"output_mode": "json", "count": 0},
            )
            if resp.status_code != 200:
                raise SplunkError(
                    f"Unexpected HTTP {resp.status_code} retrieving Splunk indexes."
                )
            payload = self._parse_json(resp, "/services/data/indexes")
            entries = payload.get("entry") or []
            indexes: List[Dict[str, Any]] = []
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                name = str(entry.get("name") or "").strip()
                if not name:
                    continue
                if not include_internal and name.startswith("_"):
                    continue
                content = entry.get("content") or {}
                indexes.append(
                    {
                        "name": name,
                        "total_event_count": int(content.get("totalEventCount") or 0),
                        "disabled": bool(content.get("disabled", False)),
                    }
                )
            indexes.sort(key=lambda item: (-item["total_event_count"], item["name"]))
            return indexes
