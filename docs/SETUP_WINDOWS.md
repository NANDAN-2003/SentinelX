# SentinelX — Windows Local Setup & Verification Guide

This guide covers local development on Windows PowerShell for the **Phase 1 Backend & Detection Registry**.

---

## 1. Prerequisites

- **Python:** Python 3.9+ (`py -3.13` or Python 3.9–3.13 on `PATH`)
- **Git:** Git for Windows
- **Node.js:** v20+ (used starting in Phase 7 for the React/Vite frontend)

> **Windows Note:** If bare `python` points to the Microsoft Store alias, invoke Python explicitly via `py -3.13` (or your installed `python.exe` path) when creating `.venv`.

---

## 2. Backend Environment Setup

From the repository root (`d:\projects\SentinelX`):

```powershell
# 1. Create and activate the virtual environment
py -3.13 -m venv .venv
.\.venv\Scripts\Activate.ps1

# 2. Install backend + test dependencies
python -m pip install -r backend\requirements-dev.txt

# 3. Create your local .env from the template
Copy-Item .env.example .env
```

Generate a local `JWT_SECRET_KEY` and set it inside `.env`:

```powershell
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

---

## 3. Database Migration & Initial Sync

Run commands from the `backend` directory:

```powershell
Set-Location backend

# Apply Alembic migrations (creates sentinelx.db)
alembic upgrade head

# Create an initial admin user interactively (prompts for password)
python -m app.cli create-user --username admin --email admin@sentinelx.local --role admin

# Import existing detections/ and mitre/attack-mapping.csv into SQLite
python -m app.cli sync-repo
```

---

## 4. Run the API Server

```powershell
Set-Location backend
uvicorn app.main:app --host 127.0.0.1 --port 8001 --reload
```

Interactive OpenAPI docs will be available at `http://127.0.0.1:8001/docs`.

---

## 4B. Frontend Setup & Run (React + Vite)

In a second PowerShell terminal from the repository root (`d:\projects\SentinelX`):

```powershell
Set-Location frontend
npm install
npm run dev
```

Open `http://127.0.0.1:5173` in your browser (Vite proxies `/api/*` to `http://127.0.0.1:8001` by default, configurable via `VITE_BACKEND_URL`).

To run frontend tests and production build verification:

```powershell
Set-Location frontend
npm test
npm run build
```

---

## 5. Run Automated Tests

```powershell
Set-Location backend
pytest
```

Optional linter check:

```powershell
ruff check app tests
```

---

## 6. Manual API Verification (PowerShell)

```powershell
# 1. Health check
Invoke-RestMethod http://127.0.0.1:8000/api/v1/health

# 2. Login and store bearer token
$loginBody = @{ username = "admin"; password = "<YOUR_PASSWORD>" } | ConvertTo-Json
$token = (Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8000/api/v1/auth/login -ContentType "application/json" -Body $loginBody).access_token
$headers = @{ Authorization = "Bearer $token" }

# 3. List synced detections (should include SENTINELX-WIN-001)
Invoke-RestMethod -Headers $headers http://127.0.0.1:8000/api/v1/detections

# 4. Inspect MITRE ATT&CK coverage
Invoke-RestMethod -Headers $headers http://127.0.0.1:8000/api/v1/mitre/coverage
```
