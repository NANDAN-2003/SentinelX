# SentinelX — Incident Investigation, Correlation & Timeline Guide

SentinelX structures SOC investigations around verifiable telemetry, explainable multi-signal correlations, and strict timestamp provenance.

---

## 1. Incident Lifecycle

Incidents support the following statuses:
`new` -> `investigating` -> `contained` -> `resolved` -> `closed`

Every status transition, analyst note, evidence attachment, and detection/test-run link is recorded in `audit_logs`.

### Creating Incidents
- **From a Splunk Fired Alert:** `POST /api/v1/incidents/from-splunk-alert` converts alert fields and sample events into an incident, links matching detections/MITRE mappings, and preserves original `_time` and `_indextime` timestamps without inventing missing ones.
- **From Analyst-Selected Events:** `POST /api/v1/incidents` creates an incident directly with attached telemetry events.

---

## 2. Chronological Timeline (`GET /api/v1/incidents/{incident_id}/timeline`)

Each timeline entry separates three timestamp layers:
- `telemetry_timestamp`: Original endpoint/event `_time` (`null` if unavailable — never fabricated).
- `ingestion_timestamp`: Splunk `_indextime` or ingestion timestamp (`null` if unavailable).
- `incident_timestamp`: SentinelX record creation / note / evidence timestamp.

Every entry states `timestamp_source` (`telemetry`, `ingestion`, or `incident`) used for sorting, and supports filtering by `entry_type`, `host`, `user`, `severity`, and `sort_order` (`asc` / `desc`).

---

## 3. Explainable Incident Correlation (`POST /api/v1/correlations/run`)

The correlation engine evaluates configurable fields (`host`, `user`, `source_ip`, `process`, `detection_id`) within `time_window_minutes` and `min_shared_fields`.

- **Anti-False-Correlation Guardrail:** By default (`allow_ip_only_correlation=false`), SentinelX **refuses** to group incidents that share only `source_ip`, because a shared IP address alone is not proof of malicious activity.
- Every correlation group stores `matched_fields`, `matched_entities`, `rules_applied`, `time_window_minutes`, `confidence`, and a plain-English `explanation`.
