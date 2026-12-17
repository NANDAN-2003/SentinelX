# SentinelX — Project Audit

> [!NOTE]
> **Current Implementation Status (Updated 2026-12-17): Phases 1–8 Complete**
>
> The audit below preserves the **original pre-implementation baseline (2026-12-10)** for historical traceability. Since that initial audit, **Phases 1–8** of [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md) have been completed:
> - **Phase 1 (Backend Core & Registry):** FastAPI, SQLAlchemy 2.x, SQLite + Alembic migrations, Argon2/JWT auth with RBAC (`admin`, `detection_engineer`, `analyst`, `viewer`), detection CRUD/versioning/import/export, MITRE ATT&CK CSV sync, and `audit_logs`.
> - **Phase 2 (Splunk REST Integration):** TLS-verified `:8089` client, `/api/v1/splunk/*` health, index, event, alert, and approved detection execution endpoints, plus SPL safety guardrails (`spl_guard.py`).
> - **Phase 3 (Validation Engine):** Structured test cases & runs with 5-state taxonomy (`PASS`, `FAIL`, `DATA_UNAVAILABLE`, `SPLUNK_UNREACHABLE`, `EXECUTION_ERROR`), prerequisite checks, latency tracking, and Markdown report exports.
> - **Phase 4 (Controlled Simulations):** Safe synthetic replay & optional Splunk HEC (`:8088`) client with confirmation gates, privileged-account blocks, and `sentinelx_simulated=true` tagging.
> - **Phase 5 (Incidents, Correlation & Timeline):** Incident management, Splunk alert ingestion, multi-signal explainable correlation, and 3-timestamp chronological timelines.
> - **Phase 6 (Response Simulator & Security Hardening):** Dual-control approval-gated simulated containment actions, sliding-window rate limiting, and [SECURITY.md](SECURITY.md).
> - **Phase 7 (SOC Web UI):** React + TypeScript + Vite dark-theme dashboard and pages (`Dashboard`, `Detections`, `Validation Engine`, `Simulations`, `Incidents`, `MITRE ATT&CK`, `Splunk & Audit`).
> - **Phase 8 (Expansion, Docs & CI):** 8 Windows/Linux SPL detections in `detections/`, MITRE mappings, Windows/Splunk/testing runbooks, and GitHub Actions CI (`.github/workflows/ci.yml`).
> - **Post-Phase-8 Hardening:** JWT `jti` logout revocation blocklist (`POST /api/v1/auth/logout`), rate limiting on heavy Splunk/validation/simulation endpoints, and explicit Splunk pre-flight checks for `SENTINELX-WIN-001`.

---

## Historical Baseline Audit (2026-12-10)

**Audit Date:** 2026-12-10  
**Repository Root:** `d:\projects\SentinelX`  
**Git Branch / Head:** `master` @ `eace9d8` (*Initial commit: SentinelX project setup and first Windows detection*)  
**Working Tree Status:** Initial baseline snapshot (prior to Phases 1–8 implementation)

---

## 1. Executive Summary

SentinelX is currently at the **early detection-engineering lab stage**. It contains a minimal, well-organized documentation and rule-artifact repository with **one working Windows SPL detection (`SENTINELX-WIN-001`)**, a manual positive/negative validation report, and an initial MITRE ATT&CK CSV mapping.

There is **no application backend, frontend, database, automated test suite, or programmatic Splunk REST API integration yet**. All platform workflows described in the project vision (detection lifecycle, automated validation, safe simulations, incident management, explainable correlation, timelines, response simulation, and SOC dashboard) remain to be built around—and without breaking—the existing SPL, CSV, and documentation artifacts.

---

## 2. Current Repository Inventory

| Path | Type | Status | Purpose / Notes |
| --- | --- | --- | --- |
| `.gitignore` | Config | Committed | Ignores `.env`, `.env.*`, `*.pem`, `*.key`, `secrets/`, `*.log`, `*.raw`, `*.evtx`, `*.pcap`, Python venv/cache, Node `node_modules/`, `dist/`. |
| `README.md` | Docs | Committed | High-level project overview, lab topology (Splunk Enterprise host, Windows 11 VM, Kali VM), implemented vs planned features. |
| `detections/windows/failed-login-bruteforce.spl` | Detection Rule | Committed | SPL query for Windows Event ID `4625` brute-force detection (`>= 3` failed attempts in 5m). |
| `detections/linux/` | Directory | Empty | Placeholder for Linux detection rules (untracked by Git while empty). |
| `docs/detection-test-reports/windows-bruteforce-test.md` | Test Report | Modified (uncommitted) | Manual test report for `SENTINELX-WIN-001`. Lines 1–104 committed; lines 105–153 add Negative Test (Section 10), Threshold Validation (Section 11), and Test Limitations (Section 12). |
| `mitre/attack-mapping.csv` | Mapping Data | Committed | 9-column CSV mapping `SENTINELX-WIN-001` to `TA0006` / `T1110` / `T1110.001`. |
| `reports/` | Directory | Empty | Intended for generated reports (untracked while empty). |
| `simulations/windows/` | Directory | Empty | Intended for Windows simulation scripts/configs (untracked while empty). |
| `splunk/alerts/` | Directory | Empty | Intended for Splunk alert configs/exports (untracked while empty). |

### Local Environment Observations
- **OS:** Windows (`d:\projects\SentinelX`)
- **Python:** Python 3.13 (64-bit) available via `py` launcher (`C:\WINDOWS\py.exe`); bare `python.exe` points to the Microsoft Store stub and fails unless invoked via `py` or a virtual environment.
- **Node.js / npm:** Node `v20.12.2`, npm `10.5.2` installed.
- **Git:** `2.42.0.windows.2` installed.
- **Dependencies:** No `requirements.txt`, `pyproject.toml`, `package.json`, or `.env.example` exists yet.

---

## 3. What Is Implemented and Working

1. **External Lab Telemetry Pipeline (documented):**
   - Splunk Enterprise running on the physical Windows host.
   - Windows 11 VM (`DESKTOP-01LOC5F`) forwarding `WinEventLog:Security` via Splunk Universal Forwarder.
   - Kali Linux VM designated for controlled security testing.
2. **Detection `SENTINELX-WIN-001` (`detections/windows/failed-login-bruteforce.spl`):**
   - Filters `WinEventLog:Security` for `EventCode=4625` over `earliest=-5m`.
   - Normalizes `target_user=lower(user)` and `source_ip=coalesce(src_ip,"unknown")`.
   - Uses `streamstats time_window=5m count as failed_attempts by host target_user source_ip` and alerts when `failed_attempts >= 3`.
   - Outputs `_time`, `host`, `target_user`, `source_ip`, `failed_attempts`, `severity`, `detection_name`.
3. **Manual Positive & Negative Validation (`windows-bruteforce-test.md`):**
   - Negative test: 2 failed logins via `runas` (`SentinelX_Test`) produced rolling counts `1` and `2` and zero detection matches.
   - Positive test: 3rd failed login within 5 minutes produced `failed_attempts = 3`, `severity = high`, and triggered the scheduled Splunk alert `SentinelX - Windows Brute Force Detection`.
4. **MITRE ATT&CK CSV Schema (`mitre/attack-mapping.csv`):**
   - Clean tabular structure covering `detection_id,detection_name,platform,tactic_id,tactic_name,technique_id,technique_name,sub_technique_id,sub_technique_name`.
5. **Baseline Secret Hygiene (`.gitignore`):**
   - Prevents accidental commits of `.env*`, keys/certs, `secrets/`, raw logs/pcaps/evtx, and build artifacts.

---

## 4. Architectural Weaknesses, Bugs, and Gaps

### 4.1 Missing Application Platform
- No backend API, database schema, migration pipeline, or frontend UI exists yet.
- No programmatic Splunk Enterprise REST API integration (`:8089`) exists; all searches and alert checks are manual.
- No automated validation engine, simulation runner, incident management, correlation engine, timeline, or response simulator exists.

### 4.2 Detection & SPL Design Observations (`failed-login-bruteforce.spl`)
- **Hardcoded `index=*`:** Searches all Splunk indexes rather than a configurable index (e.g., `index=wineventlog` or `index=main`), which degrades performance and limits scoped testing.
- **Embedded `earliest=-5m`:** Hardcoding relative time inside the `.spl` file prevents re-running the exact file over historical/synthetic replay time windows without wrapping or overriding time bounds in the Splunk search job API.
- **Field Extraction Dependency:** Relies on `user` and `src_ip` (typically provided by `Splunk_TA_windows` or custom extractions) rather than raw `Account_Name` / `Source_Network_Address`. If the TA is absent or disabled on another index, `user` may be null and `source_ip` falls back to `"unknown"`.
- **Unbounded `sort 0 _time`:** On high-volume event streams, `sort 0` can hit Splunk's `maxout` memory/truncation limits.
- **Fragmented Detection Metadata:** `SENTINELX-WIN-001`'s ID, description, author, version, status, false-positive notes, required telemetry, and limitations are split across prose in `windows-bruteforce-test.md` and `mitre/attack-mapping.csv` rather than stored in a structured definition linked to the `.spl` file.

> **Preservation Note:** Per project requirements, `detections/windows/failed-login-bruteforce.spl` and ID `SENTINELX-WIN-001` will **not** be silently modified or overwritten. Any SPL adjustments will be proposed explicitly as versioned updates or search-job time-bound parameters.

### 4.3 Data & Schema Coupling
- `mitre/attack-mapping.csv` stores `detection_name` and `platform` alongside `detection_id`. Without validation/sync, renaming a detection in the database or `.spl` metadata could cause drift against the CSV.
- Empty directories (`detections/linux`, `reports`, `simulations/windows`, `splunk/alerts`) are invisible to `git clone` until populated.

### 4.4 Documentation & Repo Hygiene Bugs
- **Escaped Markdown Characters:** `README.md` and lines 1–104 of `docs/detection-test-reports/windows-bruteforce-test.md` contain literal backslash escapes (`\#`, `\-`, `\&`, `1\.`, `\_`, `\*\*`), likely from a rich-text export, which render poorly in standard Markdown renderers.
- **Uncommitted Local Work:** `docs/detection-test-reports/windows-bruteforce-test.md` has unstaged changes (Sections 10–12).
- **Incomplete `.gitignore`:** Missing ignores for SQLite databases (`*.db`, `*.sqlite`, `*.sqlite3`), test/linter caches (`.pytest_cache/`, `.ruff_cache/`, `htmlcov/`, `.coverage`), and IDE folders.
- **Missing `.env.example`:** No documented environment variable contract exists yet for Splunk URL, auth mode, indexes, or backend secrets.

---

## 5. Duplication Check

- **Application Code:** No duplication exists because no application code is present yet.
- **Artifact Avoidance:** Future implementation must **not** create a duplicate detection store that ignores `detections/` or `mitre/attack-mapping.csv`. Instead:
  - The backend will parse/import `detections/**/*.spl` (plus optional metadata sidecars) and `mitre/attack-mapping.csv` into SQLite while supporting safe export back to those canonical formats.
  - Existing manual test reports in `docs/detection-test-reports/` must remain untouched; automated validation records will live in SQLite and exportable reports under `reports/`.

---

## 6. Recommended Next Actions

1. Review and commit or keep intact the uncommitted additions in `docs/detection-test-reports/windows-bruteforce-test.md` (no automated git commits will be made).
2. Approve the target architecture in [ARCHITECTURE.md](file:///d:/projects/SentinelX/docs/ARCHITECTURE.md) and the phased roadmap in [IMPLEMENTATION_PLAN.md](file:///d:/projects/SentinelX/docs/IMPLEMENTATION_PLAN.md).
3. Begin **Phase 1: Core Backend Foundation, Configuration & Detection Registry**, preserving all existing files.
