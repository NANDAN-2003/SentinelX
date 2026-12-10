# SentinelX — Phased Implementation Plan

Each phase is designed to be small, testable, and independently verifiable before moving to the next phase. Existing files (`detections/windows/failed-login-bruteforce.spl`, `mitre/attack-mapping.csv`, `docs/detection-test-reports/windows-bruteforce-test.md`, `README.md`) will be preserved throughout.

---

## Phase Overview

| Phase | Name | Primary Outcome | Depends On |
| --- | --- | --- | --- |
| **Phase 1** | Backend Skeleton, Config, Auth & Detection Registry | FastAPI + SQLite + Alembic + `.env.example` + local auth/RBAC + Detection CRUD/versioning + import/export of `SENTINELX-WIN-001` & `mitre/attack-mapping.csv` | Approval |
| **Phase 2** | Splunk Enterprise REST Integration & Health | Secure Splunk `:8089` client, TLS handling, health endpoint, safe SPL validator, approved search & alert retrieval, mocked + unit tests | Phase 1 |
| **Phase 3** | Detection Validation Engine | Positive/negative/threshold/boundary/regression test runner with 5-state outcome classification (`PASS`, `FAIL`, `DATA_UNAVAILABLE`, `SPLUNK_UNREACHABLE`, `EXECUTION_ERROR`) & latency tracking | Phase 2 |
| **Phase 4** | Controlled Security Simulation Module | Safe synthetic log replay & lab simulation templates (Windows 4625, benign PowerShell, Sysmon, Linux auth) with strict safety gates & `is_simulated` tagging | Phase 3 |
| **Phase 5** | Incident Management, Explainable Correlation & Timeline | Incident CRUD, Splunk alert ingestion, multi-field explainable correlation engine, 3-timestamp chronological timeline | Phase 2 |
| **Phase 6** | Approval-Gated Response Simulator & Audit Hardening | Simulated containment actions (`pending_approval` -> `approved` -> `simulated_executed`), full audit log viewer, rate limiting, `SECURITY.md` threat model | Phase 5 |
| **Phase 7** | React + TypeScript + Vite SOC Frontend | Dark-theme SOC UI wired to all real backend endpoints (Dashboard, Detections, Validation, Simulations, Incidents/Timeline, MITRE matrix, Settings) | Phases 1–6 |
| **Phase 8** | End-to-End Verification, Documentation & CI | Windows setup/runbooks, CI workflow (pytest + frontend build/tests), expanded Windows & Linux detections, interview demo walkthrough | Phase 7 |

---

## Detailed Phase Breakdown

### Phase 1 — Backend Skeleton, Config, Auth & Detection Registry (Recommended First Phase)
- **Scope:**
  - Expand `.gitignore` for SQLite/test caches; create `.env.example`.
  - Initialize `backend/` with FastAPI, Pydantic v2 (`pydantic-settings`), SQLAlchemy 2.x, Alembic, and `pytest`.
  - Implement local authentication (Argon2/bcrypt password hashing, JWT bearer auth, `admin` / `detection_engineer` / `analyst` / `viewer` roles) and `audit_logs`.
  - Implement `detections`, `detection_versions`, and `mitre_mappings` models, repositories, services, and `/api/v1/detections` + `/api/v1/mitre` endpoints.
  - Build canonical importer/exporter that reads `detections/windows/failed-login-bruteforce.spl` (`SENTINELX-WIN-001`) and `mitre/attack-mapping.csv` without modifying the source files.
- **Verification:** `pytest` suite covering DB migrations, detection CRUD, versioning, CSV/SPL import/export, auth/RBAC denial checks, and OpenAPI schema.

### Phase 2 — Splunk Enterprise REST Integration & Health
- **Scope:**
  - Implement `integrations/splunk/` (`SplunkClient`) using Splunk REST API `:8089` (token or basic/session auth, TLS enabled by default with optional custom CA path, timeouts).
  - Implement SPL safety validator (blocks destructive/mutation commands, enforces approved-query or parameterized execution).
  - Add `/api/v1/splunk/health`, `/api/v1/splunk/alerts`, and `/api/v1/splunk/detections/{id}/run` endpoints.
- **Verification:** Mocked `httpx` tests covering 200 OK, 401 auth failure, TLS error, connection timeout, unreachable host, malformed SPL (400), and blocked dangerous SPL commands; optional manual live test against your Splunk instance.

### Phase 3 — Detection Validation Engine
- **Scope:**
  - Implement `detection_test_cases` and `detection_test_runs` models and validation service.
  - Seed positive, negative, and boundary test definitions for `SENTINELX-WIN-001` matching `windows-bruteforce-test.md`.
  - Implement outcome evaluator distinguishing `PASS`, `FAIL`, `DATA_UNAVAILABLE`, `SPLUNK_UNREACHABLE`, and `EXECUTION_ERROR`, plus duration and latency metrics.
  - Add `/api/v1/validations` endpoints and exportable Markdown/JSON reports to `reports/`.
- **Verification:** Unit & API tests simulating threshold met (`>=3`), threshold not met (`2`), missing telemetry (`DATA_UNAVAILABLE`), and Splunk offline (`SPLUNK_UNREACHABLE`).

### Phase 4 — Controlled Security Simulation Module
- **Scope:**
  - Implement safe simulation scenario registry (`simulation_scenarios`, `simulation_runs`) supporting synthetic replay (Splunk HEC/JSON preview) and documented safe lab playbooks (Windows 4625 test account, benign PowerShell, Sysmon benign process, Linux SSH failure).
  - Enforce confirmation gate for external targets, allowlist-only safe commands, and mandatory `is_simulated=true` marking.
  - Link simulation runs directly to `detection_test_runs`.
- **Verification:** Security tests proving arbitrary commands/dangerous payloads are rejected, confirmation is enforced, and simulated events are clearly tagged.

### Phase 5 — Incident Management, Explainable Correlation & Timeline
- **Scope:**
  - Implement `incidents`, `incident_events`, `incident_notes`, `incident_evidence`, and `correlation_groups`.
  - Build alert-to-incident creation from real Splunk fired alerts or analyst-selected search results.
  - Implement configurable correlation engine (`host`, `user`, `source_ip`, `process`, `detection_id`, `time_window`) producing explicit match explanations and preventing single-IP false conclusions.
  - Implement chronological timeline endpoint separating `telemetry_timestamp`, `ingestion_timestamp`, and `incident_timestamp`.
- **Verification:** Tests for incident state transitions, evidence attachment, correlation explanation accuracy, and strict timestamp ordering without fabricated timestamps.

### Phase 6 — Approval-Gated Response Simulator & Security Hardening
- **Scope:**
  - Implement `response_simulations` workflow (`requested` -> `pending_approval` -> `approved`/`rejected` -> `simulated_executed`).
  - Enforce dual-step / role-gated approval and prevent self-approval where configured; never perform real OS/AD/firewall changes.
  - Add API rate limiting, audit log query API, and publish `docs/SECURITY.md` (threat model, security controls, local prototype trade-offs).
- **Verification:** Authorization tests ensuring unapproved actions cannot execute and analysts without approval rights receive `403`.

### Phase 7 — React + TypeScript + Vite SOC Frontend
- **Scope:**
  - Initialize `frontend/` with Vite, React, TypeScript, accessible dark-theme UI, routing, and typed API client.
  - Build pages:
    1. **Dashboard** (real metrics, Splunk health badge, severity breakdown, empty states, optional clearly labeled Demo Mode).
    2. **Detections** (list, filter, detail, SPL viewer, version history, enable/disable, import/export).
    3. **Validation** (test cases, run tests, 5-state status badges, evidence & latency view).
    4. **Simulations** (safe scenario catalog, confirmation modal, simulation history).
    5. **Incidents** (list, investigation workspace, notes, evidence, correlation explanations, 3-layer timeline, response simulator).
    6. **MITRE ATT&CK** (coverage matrix strictly derived from mapped detections).
    7. **Settings & Audit** (Splunk connectivity status/config view without exposing secrets, audit log).
- **Verification:** `npm run build`, TypeScript check (`tsc --noEmit`), and component/API integration tests.

### Phase 8 — End-to-End Verification, Documentation & Expansion
- **Scope:**
  - Add additional Windows & Linux SPL detections (e.g., Windows PowerShell encoded command, Linux SSH brute force) with MITRE mappings and test cases.
  - Complete `README.md`, `docs/SPLUNK_INTEGRATION.md`, detection authoring/testing guides, and troubleshooting guide with Windows PowerShell commands.
  - Add GitHub Actions CI (backend `pytest` + frontend `tsc`/`build`/tests).
- **Verification:** Full backend test suite, frontend production build, and documented manual end-to-end verification checklist against Splunk Enterprise.

---

## Prerequisites & Risks

### Prerequisites
1. **Python Invocation on Windows:** Use `py -3.13 -m venv .venv` (since bare `python` currently resolves to the Windows Store alias).
2. **Splunk Enterprise Access (for Phase 2+ live checks):** Splunk management port (`8089`) reachable from the dev host, a valid Splunk API token or dedicated least-privilege service account, and known Windows index name(s) (e.g., `main` or `wineventlog`).
3. **Lab Safety:** Keep the Windows 11 test account (`SentinelX_Test`) and Kali VM isolated to your authorized lab network.

### Key Risks & Mitigations
| Risk | Impact | Mitigation |
| --- | --- | --- |
| **SPL `index=*` & `earliest=-5m` in `SENTINELX-WIN-001`** | Slow searches or inability to test historical/replayed time windows cleanly | Keep original `.spl` untouched; allow Splunk search job API `earliest_time`/`latest_time` overrides or explicitly propose a versioned `.spl` improvement later. |
| **Missing `Splunk_TA_windows` field extractions (`user`, `src_ip`)** | Validation tests could fail or return `"unknown"` IPs if fields differ across indexes | Add a Splunk field-check prerequisite in Phase 2/3 validation tests. |
| **Self-signed Splunk `:8089` TLS certificate in local lab** | Strict TLS verification fails out-of-the-box | Keep `SPLUNK_VERIFY_TLS=true` by default and support `SPLUNK_CA_BUNDLE` in `.env` so users can trust their lab cert properly rather than disabling TLS globally. |
| **Scope Creep across 8 large modules** | Half-finished code or broken UI/API wiring | Enforce strict phase gates: backend tests pass and are verified by you before moving to the next phase. |
| **Uncommitted local changes in `windows-bruteforce-test.md`** | Risk of losing manual test notes during git operations | Never overwrite or reset the file; let you review and commit it when ready. |
