# SentinelX — Detection Validation & Testing Guide

SentinelX evaluates detections through structured test definitions (`positive`, `negative`, `threshold`, `boundary`, `regression`) against Splunk Enterprise telemetry.

---

## 1. Outcome Taxonomy

SentinelX never reports a validation test as `PASS` merely because an SPL query returned HTTP 200. Every test run records one of five explicit outcomes:

| Status | Meaning |
| --- | --- |
| `PASS` | Observed alert outcome, match count, severity, and required fields matched expectations. |
| `FAIL` | Telemetry existed and search ran, but the rule missed an expected alert or triggered a false positive. |
| `DATA_UNAVAILABLE` | Prerequisite telemetry check returned fewer events than `min_prerequisite_events` (prevents false negative passes when log forwarding is broken). |
| `SPLUNK_UNREACHABLE` | Splunk REST API could not be reached, TLS failed, or authentication was rejected. |
| `EXECUTION_ERROR` | Test could not execute due to malformed SPL, timeout, or disabled detection rule. |

---

## 2. Default Seeded Tests for `SENTINELX-WIN-001`

After syncing repository detections (`POST /api/v1/detections/sync-repo`), engineers/admins can seed the canonical brute-force test suite (`POST /api/v1/validations/seed-defaults`):

- `TEST-WIN-001-POS` (`positive`): verifies `>= 3` Event ID `4625` events trigger `SENTINELX-WIN-001` with `severity=high` and required output fields.
- `TEST-WIN-001-NEG` (`negative`): verifies `1–2` Event ID `4625` events are present in Splunk and produce `0` detection hits.
- `TEST-WIN-001-BND` (`boundary`): validates the exact threshold boundary (`failed_attempts >= 3`).

---

## 3. API Endpoints

| Method & Path | Required Role | Purpose |
| --- | --- | --- |
| `GET /api/v1/validations/cases` | Any authenticated user | List test cases (filterable by `detection_id`, `test_type`). |
| `POST /api/v1/validations/cases` | `admin`, `detection_engineer` | Create a new validation test case. |
| `POST /api/v1/validations/seed-defaults` | `admin`, `detection_engineer` | Seed default tests for `SENTINELX-WIN-001`. |
| `POST /api/v1/validations/cases/{test_id}/run` | `admin`, `detection_engineer`, `analyst` | Execute a test case against Splunk and store evidence + latency. |
| `GET /api/v1/validations/runs` | Any authenticated user | List execution history. |
| `GET /api/v1/validations/runs/{run_id}/report` | Any authenticated user | Export Markdown validation report. |
| `GET /api/v1/validations/summary` | Any authenticated user | Aggregate real pass/fail/unavailable/unreachable counts and pass rate. |
