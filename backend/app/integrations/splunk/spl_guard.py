"""SPL safety validation, literal escaping, and time-bound guardrails."""

from __future__ import annotations

import re
from typing import List, Optional, Tuple

DANGEROUS_SPL_PATTERNS: List[Tuple[re.Pattern[str], str]] = [
    (
        re.compile(r"\|\s*delete\b", re.IGNORECASE),
        "Dangerous SPL command '| delete' is disallowed.",
    ),
    (
        re.compile(r"\|\s*script\b", re.IGNORECASE),
        "Arbitrary '| script' execution is disallowed.",
    ),
    (
        re.compile(r"\|\s*run\b", re.IGNORECASE),
        "External command '| run' is disallowed.",
    ),
    (
        re.compile(r"\|\s*outputlookup\b", re.IGNORECASE),
        "Lookup mutation '| outputlookup' is disallowed.",
    ),
    (
        re.compile(r"\|\s*outputcsv\b", re.IGNORECASE),
        "File write '| outputcsv' is disallowed.",
    ),
    (
        re.compile(r"\|\s*collect\b", re.IGNORECASE),
        "Index mutation '| collect' is disallowed.",
    ),
    (
        re.compile(r"\|\s*sendemail\b", re.IGNORECASE),
        "Outbound '| sendemail' is disallowed.",
    ),
    (
        re.compile(r"\|\s*rest\b", re.IGNORECASE),
        "Direct '| rest' calls inside detection SPL are disallowed.",
    ),
    (
        re.compile(r"\|\s*savedsearch\b", re.IGNORECASE),
        "Nested '| savedsearch' invocation is disallowed.",
    ),
]

TIME_SPEC_RE = re.compile(
    r"^(?:now|-\d+[smhdwMy](?:@[smhdwMy])?|\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?|\d{10}(?:\.\d+)?)$"
)
SAFE_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9_.:@\\/*-]+$")
SAFE_INDEX_RE = re.compile(r"^[A-Za-z0-9_-]+$")


def check_spl_safety(spl_query: str) -> List[str]:
    """Return a list of safety errors for an SPL query; empty list means safe."""
    errors: List[str] = []
    stripped = (spl_query or "").strip()
    if len(stripped) < 3:
        errors.append("SPL query cannot be empty.")
        return errors

    if "\x00" in stripped:
        errors.append("SPL query contains invalid null bytes.")

    for pattern, message in DANGEROUS_SPL_PATTERNS:
        if pattern.search(stripped):
            errors.append(message)

    return errors


def prepare_spl_for_search_job(spl_query: str) -> str:
    """Validate and normalize SPL for Splunk /services/search/jobs."""
    errors = check_spl_safety(spl_query)
    if errors:
        raise ValueError("; ".join(errors))

    stripped = spl_query.strip()
    if stripped.startswith("|") or stripped.lower().startswith("search "):
        return stripped
    return f"search {stripped}"


def validate_time_spec(value: str, field_name: str) -> str:
    """Validate a Splunk earliest_time or latest_time value."""
    cleaned = value.strip()
    if not TIME_SPEC_RE.match(cleaned):
        raise ValueError(
            f"Invalid {field_name} '{value}'. Use relative (-15m, -24h, now), epoch, or ISO-8601."
        )
    return cleaned


def escape_spl_literal(value: str) -> str:
    """Safely escape a string literal for inclusion inside double-quoted SPL filters."""
    if "\x00" in value or "\n" in value or "\r" in value:
        raise ValueError("Filter value contains disallowed control characters.")
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def build_safe_event_search(
    index_name: str,
    event_code: Optional[str] = None,
    host: Optional[str] = None,
    user: Optional[str] = None,
    source_ip: Optional[str] = None,
    source: Optional[str] = None,
    keyword: Optional[str] = None,
) -> str:
    """Construct a safe, parameterized SPL event query without raw user SPL injection."""
    idx = index_name.strip()
    if idx != "*" and not SAFE_INDEX_RE.match(idx):
        raise ValueError(f"Invalid Splunk index name '{index_name}'.")

    clauses = [f"search index={idx}"]
    if source:
        clauses.append(f"source={escape_spl_literal(source.strip())}")
    if event_code:
        ec = event_code.strip()
        if not re.match(r"^\d{1,6}$", ec):
            raise ValueError("event_code must be numeric.")
        clauses.append(f"EventCode={ec}")
    if host:
        clauses.append(f"host={escape_spl_literal(host.strip())}")
    if user:
        escaped_user = escape_spl_literal(user.strip())
        clauses.append(f"(user={escaped_user} OR Account_Name={escaped_user})")
    if source_ip:
        escaped_ip = escape_spl_literal(source_ip.strip())
        clauses.append(f"(src_ip={escaped_ip} OR Source_Network_Address={escaped_ip})")
    if keyword and keyword.strip():
        # Double-quoted literal ensures Splunk searches _raw safely without interpreting pipes
        clauses.append(escape_spl_literal(keyword.strip()))

    clauses.append("| sort 200 -_time")
    return " ".join(clauses)
