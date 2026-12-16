"""Controlled Splunk HTTP Event Collector (HEC) client for synthetic log replay."""

from __future__ import annotations

import ssl
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

import httpx

from app.core.config import Settings
from app.integrations.splunk.client import sanitize_base_url
from app.integrations.splunk.exceptions import (
    SplunkAuthError,
    SplunkConfigError,
    SplunkError,
    SplunkTimeoutError,
    SplunkTLSError,
    SplunkUnreachableError,
)


class SplunkHecClient:
    """Ships explicitly tagged synthetic telemetry to Splunk HEC (/services/collector/event)."""

    def __init__(
        self,
        settings: Settings,
        transport: Optional[httpx.BaseTransport] = None,
    ) -> None:
        self.settings = settings
        self.transport = transport

    def _resolve_verify_option(self) -> Union[bool, ssl.SSLContext]:
        ca_bundle = (self.settings.splunk_hec_ca_bundle or "").strip()
        if ca_bundle:
            ca_path = Path(ca_bundle)
            try:
                exists = ca_path.is_file()
            except OSError as exc:
                raise SplunkConfigError(
                    f"Cannot access configured SPLUNK_HEC_CA_BUNDLE: {exc}"
                ) from exc
            if not exists:
                raise SplunkConfigError("Configured SPLUNK_HEC_CA_BUNDLE file does not exist.")
            try:
                return ssl.create_default_context(cafile=str(ca_path))
            except (ssl.SSLError, OSError, ValueError) as exc:
                raise SplunkTLSError(
                    f"Failed to load SPLUNK_HEC_CA_BUNDLE certificate: {exc}"
                ) from exc
        return self.settings.splunk_hec_verify_tls

    def send_synthetic_events(
        self,
        events: List[Dict[str, Any]],
        index_name: Optional[str] = None,
    ) -> int:
        """Send synthetic events stamped with sentinelx_simulated=true to Splunk HEC."""
        hec_url = (self.settings.splunk_hec_url or "").strip()
        hec_token = (self.settings.splunk_hec_token or "").strip()
        if not hec_url or not hec_token:
            raise SplunkConfigError(
                "SPLUNK_HEC_URL and SPLUNK_HEC_TOKEN must be configured for splunk_hec mode."
            )

        base_url = sanitize_base_url(hec_url)
        target_index = (index_name or self.settings.splunk_simulation_index).strip()
        verify = self._resolve_verify_option()
        timeout = httpx.Timeout(float(self.settings.splunk_request_timeout_seconds))

        kwargs: Dict[str, Any] = {
            "base_url": base_url,
            "headers": {
                "Authorization": f"Splunk {hec_token}",
                "Content-Type": "application/json",
            },
            "verify": verify,
            "timeout": timeout,
        }
        if self.transport is not None:
            kwargs["transport"] = self.transport

        sent = 0
        with httpx.Client(**kwargs) as client:
            for item in events:
                payload = {
                    "index": target_index,
                    "source": str(item.get("source") or "sentinelx:simulation"),
                    "sourcetype": str(item.get("sourcetype") or "sentinelx:synthetic"),
                    "host": str(item.get("host") or "SENTINELX-SIM-HOST"),
                    "event": {**item, "sentinelx_simulated": True},
                }
                try:
                    resp = client.post("/services/collector/event", json=payload)
                except httpx.TimeoutException as exc:
                    raise SplunkTimeoutError(
                        "Timed out sending synthetic event to Splunk HEC."
                    ) from exc
                except httpx.ConnectError as exc:
                    cause = exc.__cause__
                    if isinstance(cause, ssl.SSLError) or "SSL" in str(exc):
                        raise SplunkTLSError(
                            "Splunk HEC TLS certificate verification failed."
                        ) from exc
                    raise SplunkUnreachableError(
                        f"Unable to reach Splunk HEC at {base_url}."
                    ) from exc

                if resp.status_code in (401, 403):
                    raise SplunkAuthError(
                        f"Splunk HEC rejected token (HTTP {resp.status_code})."
                    )
                if resp.status_code != 200:
                    raise SplunkError(f"Splunk HEC returned HTTP {resp.status_code}.")
                sent += 1

        return sent
