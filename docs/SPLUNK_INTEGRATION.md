# SentinelX — Splunk Enterprise Integration Guide

SentinelX integrates with **Splunk Enterprise** over the Splunk REST API (`:8089`). Splunk Enterprise remains the primary SIEM responsible for event collection, indexing, search execution, and scheduled alerting.

---

## 1. Prerequisites in Splunk Enterprise

1. **REST Management Port:** Ensure Splunk Enterprise management port (`8089`) is reachable from the SentinelX backend host.
2. **Authentication (Recommended: API Token):**
   - In Splunk Web, go to **Settings -> Tokens** and create a dedicated token for SentinelX with least-privilege capabilities (`search`, `list_inputs` / index read access, and `list_alerts` if reading fired alerts).
   - Alternatively, create a dedicated Splunk service account with a strong password and set `SPLUNK_AUTH_METHOD=basic`.
3. **TLS Certificate (Recommended):**
   - `SPLUNK_VERIFY_TLS=true` and `SPLUNK_TLS_CHECK_HOSTNAME=true` are enabled by default.
   - If your local Splunk lab uses a self-signed certificate on port `8089`, export Splunk's CA certificate (`.pem`) and set `SPLUNK_CA_BUNDLE=path\to\splunk-ca.pem` in `.env` rather than disabling TLS verification.
   - Splunk's default out-of-the-box `SplunkServerDefaultCert` certificate does not include `localhost` in its CN/SAN; if connecting to `https://localhost:8089` with Splunk's default cert, set `SPLUNK_TLS_CHECK_HOSTNAME=false` alongside `SPLUNK_CA_BUNDLE` so CA signature verification remains enforced.

---

## 2. Environment Variables (`.env`)

```dotenv
SPLUNK_BASE_URL=https://localhost:8089
SPLUNK_AUTH_METHOD=token
SPLUNK_TOKEN=<your-splunk-token>
SPLUNK_USERNAME=
SPLUNK_PASSWORD=
SPLUNK_VERIFY_TLS=true
SPLUNK_CA_BUNDLE=
SPLUNK_DEFAULT_INDEX=main
SPLUNK_REQUEST_TIMEOUT_SECONDS=30
```

> **Security Rules:** Never commit `.env` or tokens to Git. SentinelX masks secrets in audit logs and never returns Splunk tokens or passwords to API callers or the frontend.

---

## 3. Implemented Phase 2 Endpoints

All endpoints require a valid SentinelX bearer JWT (`Authorization: Bearer <token>`):

| Method & Path | Required Role | Purpose |
| --- | --- | --- |
| `GET /api/v1/splunk/health` | Any authenticated user | Tests Splunk connectivity, auth, TLS, and `SPLUNK_DEFAULT_INDEX` accessibility. |
| `POST /api/v1/splunk/detections/{detection_id}/run` | `admin`, `detection_engineer`, `analyst` | Runs an approved stored detection in Splunk (`/services/search/jobs`). Disabled rules require `allow_disabled=true` + engineer/admin role. |
| `GET /api/v1/splunk/detections/{detection_id}/preflight` | `admin`, `detection_engineer`, `analyst` | Runs Splunk connectivity, SPL safety, time-window, telemetry presence, and field-extraction pre-flight checks (including `user`/`src_ip` checks for `SENTINELX-WIN-001`). |
| `GET /api/v1/splunk/events` | `admin`, `detection_engineer`, `analyst` | Queries recent security events using validated, safely escaped parameters (`index`, `event_code`, `host`, `user`, `source_ip`, `earliest_time`, `latest_time`). |
| `GET /api/v1/splunk/alerts` | `admin`, `detection_engineer`, `analyst` | Retrieves fired alerts from `/services/alerts/fired_alerts`. |

---

## 4. SPL Safety Guardrails

- Unauthenticated users cannot execute Splunk searches.
- Raw arbitrary SPL submission is **not** exposed on public or event-search endpoints.
- Stored detections and search jobs are checked by `app/integrations/splunk/spl_guard.py`, which blocks dangerous commands (`| delete`, `| script`, `| run`, `| outputlookup`, `| outputcsv`, `| collect`, `| sendemail`, `| rest`, `| savedsearch`) and validates `earliest_time` / `latest_time` formats.

---

## 5. Troubleshooting

| Health Status | Likely Cause | Fix |
| --- | --- | --- |
| `misconfigured` | Missing `SPLUNK_BASE_URL` or empty token/credentials | Check `.env` values and restart `uvicorn`. |
| `tls_error` | Self-signed Splunk `:8089` certificate not trusted | Export your Splunk CA cert and set `SPLUNK_CA_BUNDLE`. |
| `auth_failed` | Expired/invalid token or wrong username/password (HTTP 401/403) | Regenerate token in Splunk and verify user capabilities. |
| `unreachable` | Wrong host/port or firewall blocking `:8089` | Verify Splunk is running (`splunk status`) and `:8089` is open. |
| `timeout` | Search window too broad (`index=*`) or slow host | Narrow `earliest_time` or increase `SPLUNK_REQUEST_TIMEOUT_SECONDS`. |
