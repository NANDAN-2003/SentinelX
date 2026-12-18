# SentinelX — Troubleshooting & Known Limitations

---

## 1. Windows Setup Issues

### `python` Fails with "The file cannot be accessed by the system"
- **Cause:** Windows resolves bare `python.exe` to the Microsoft Store App Execution Alias (`WindowsApps`).
- **Fix:** Create the virtual environment explicitly with `py -3.13 -m venv .venv` (or the direct path to your installed `python.exe`) and activate `.\.venv\Scripts\Activate.ps1`.

### `uvicorn` Fails with `[WinError 10013] An attempt was made to access a socket in a way forbidden by its access permissions`
- **Cause:** On Windows, port `8000` is commonly occupied by **Splunk Web** (default port `8000`) or reserved by Windows Hyper-V / WinNAT excluded TCP port ranges.
- **Fix:**
  1. Check what holds or excludes port `8000`:
     ```powershell
     netstat -ano | Select-String ":8000"
     netsh interface ipv4 show excludedportrange protocol=tcp
     ```
  2. Start SentinelX on a free port such as `8001` (or `8010`):
     ```powershell
     uvicorn app.main:app --host 127.0.0.1 --port 8001 --reload
     ```
  3. Point the Vite dev proxy to that port by adding `VITE_BACKEND_URL=http://127.0.0.1:8001` in `frontend/.env.local` (or setting `$env:VITE_BACKEND_URL="http://127.0.0.1:8001"` before `npm run dev`).

### `alembic upgrade head` Fails on Missing Module `app`
- **Cause:** Alembic was invoked from the repository root instead of `backend/`.
- **Fix:** `Set-Location backend` before running `alembic upgrade head`.

### Login Returns `429 Too Many Requests`
- **Cause:** Sliding-window rate limiter on `POST /api/v1/auth/login` (default 20 requests per 60s).
- **Fix:** Wait 60 seconds or adjust `RATE_LIMIT_LOGIN_MAX_ATTEMPTS` in `.env` for local testing.

---

## 2. Splunk Integration Issues

- **`misconfigured`:** Check `SPLUNK_BASE_URL` and ensure `SPLUNK_TOKEN` (when `SPLUNK_AUTH_METHOD=token`) or `SPLUNK_USERNAME` / `SPLUNK_PASSWORD` (when `SPLUNK_AUTH_METHOD=basic`) are set in `.env`.
- **`tls_error`:** Splunk Enterprise uses a self-signed certificate on `:8089` by default. Export Splunk's root/CA `.pem` certificate and set `SPLUNK_CA_BUNDLE=C:\path\to\splunk-ca.pem` in `.env` rather than disabling `SPLUNK_VERIFY_TLS`. If Splunk's default `SplunkServerDefaultCert` triggers a hostname mismatch for `localhost`, also set `SPLUNK_TLS_CHECK_HOSTNAME=false` while keeping `SPLUNK_VERIFY_TLS=true` and `SPLUNK_CA_BUNDLE` set.
- **`DATA_UNAVAILABLE` on Validation Tests:** Ensure the Splunk index contains matching telemetry within the test's `earliest_time`..`latest_time` window and that `SENTINELX-WIN-001`'s inline `earliest=-5m` covers the generated events.

---

## 3. Frontend Issues

- **API Calls Fail in `npm run dev`:** Ensure the FastAPI backend is running on `127.0.0.1:8001` (Vite proxies `/api/*` to `http://127.0.0.1:8001` by default in `vite.config.ts`, configurable via `VITE_BACKEND_URL`).
- **Session Logged Out After Page Reload or 401:** JWT tokens are stored in `sessionStorage` and cleared automatically on `401`. Sign in again via the Login page.

---

## 4. Known Limitations

1. **Splunk Remains the Primary SIEM:** SentinelX orchestrates detection lifecycle, validation, simulations, investigations, and response simulations; it does not replace Splunk log collection, indexing, or alerting.
2. **Response Actions Are Simulation-Only:** Account locks, host isolations, IP blocks, escalations, and evidence collections never modify Active Directory, endpoints, or firewalls.
3. **Single-Node SQLite & In-Memory Rate Limiter:** Appropriate for local lab/prototype deployment; multi-worker production deployment would require PostgreSQL and a shared rate-limiter store (e.g., Redis).
4. **Live Splunk Testing Scope:** Automated CI tests mock Splunk REST/HEC responses via `httpx.MockTransport`; live telemetry validation requires a reachable Splunk Enterprise installation.
