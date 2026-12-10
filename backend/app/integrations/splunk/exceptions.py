"""Typed exception hierarchy for Splunk Enterprise integration."""

from __future__ import annotations


class SplunkError(Exception):
    """Base error for Splunk REST integration."""

    error_code: str = "splunk_error"


class SplunkConfigError(SplunkError):
    """Raised when Splunk connection or auth configuration is missing or invalid."""

    error_code = "misconfigured"


class SplunkUnreachableError(SplunkError):
    """Raised when Splunk REST API cannot be reached over the network."""

    error_code = "unreachable"


class SplunkTimeoutError(SplunkError):
    """Raised when a Splunk API call or search job exceeds the configured timeout."""

    error_code = "timeout"


class SplunkTLSError(SplunkError):
    """Raised when TLS certificate verification fails."""

    error_code = "tls_error"


class SplunkAuthError(SplunkError):
    """Raised when Splunk rejects credentials or permissions (401/403)."""

    error_code = "auth_failed"


class SplunkQueryError(SplunkError):
    """Raised when SPL syntax or search job execution fails (400/FATAL)."""

    error_code = "query_malformed"
