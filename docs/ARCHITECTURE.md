# SentinelX — Target Architecture

## 1. Architectural Principles

1. **Splunk Remains the SIEM:** Splunk Enterprise handles log collection, indexing, search execution, and scheduled alerting. SentinelX orchestrates detection lifecycle management, automated validation, safe telemetry simulation, structured investigation, correlation, timelines, and approval-gated response simulation.
2. **Modular Monolith First:** Cleanly separated backend modules under `backend/app/` allow independent evolution of Splunk integration, validation, correlation, and response simulation without premature microservices complexity.
3. **Layered Separation:**
   - **API Routers (`api/`)** — HTTP request/response validation, auth/RBAC enforcement, rate limiting.
   - **Services (`services/`)** — Business logic, validation orchestration, correlation rules, simulation safety checks.
   - **Repositories / Models (`models/`, `repositories/`)** — SQLAlchemy ORM models and database access, decoupled from business logic.
   - **Integrations (`integrations/splunk/`)** — Splunk Enterprise REST API client, SPL safety guardrails, timeout/error handling.
4. **Canonical Artifact Interop:** `detections/` (`.spl` + metadata) and `mitre/attack-mapping.csv` remain authoritative repository artifacts synced safely with the SQLite database.
5. **Security by Default:** No hardcoded secrets, TLS verification enabled by default, SPL query guardrails, no unauthenticated arbitrary SPL execution, strict simulation boundaries, and full audit logging.

---

## 2. High-Level System Architecture

```mermaid
flowchart LR
    UI["React + TypeScript + Vite UI (Dark SOC Theme)"] -->|HTTPS / JSON + Auth Token| API["FastAPI Backend (:8000)"]
    subgraph Backend["SentinelX Backend (Modular Monolith)"]
        API --> Auth["Auth, RBAC & Audit Log"]
        API --> Det["Detection Lifecycle & Versioning"]
        API --> Val["Detection Validation Engine"]
        API --> Sim["Controlled Security Simulator"]
        API --> Inc["Incident, Correlation & Timeline Engine"]
        API --> Resp["Approval-Gated Response Simulator"]
        API --> Mitre["MITRE ATT&CK Coverage Service"]
        Det & Val & Inc & Mitre & Resp --> Repo["SQLAlchemy Repositories"]
        Repo --> DB[("SQLite DB + Alembic")]
        Det <-->|Import / Export| Files["detections/*.spl & mitre/attack-mapping.csv"]
    end
    Val & Sim & Inc -->|REST API :8089 (TLS)| Splunk["Splunk Enterprise SIEM"]
    Win["Windows 11 Endpoint (UF)"] -->|Logs| Splunk
    Kali["Kali / Lab Simulator"] -.->|Controlled Benign Lab Events| Win
```

---

## 3. Target Repository Layout

```text
SentinelX/
├── .env.example                     # Documented environment template (never real secrets)
├── .gitignore                       # Expanded for DBs, caches, frontend/backend artifacts
├── README.md                        # Updated setup, features, Windows dev commands
├── detections/                      # Existing & future .spl files + optional .yaml metadata
│   ├── windows/
│   │   └── failed-login-bruteforce.spl   # Preserved SENTINELX-WIN-001
│   └── linux/
├── mitre/
│   └── attack-mapping.csv           # Preserved & validated canonical MITRE CSV
├── docs/
│   ├── PROJECT_AUDIT.md
│   ├── ARCHITECTURE.md
│   ├── IMPLEMENTATION_PLAN.md
│   ├── SECURITY.md                  # Threat model, auth/RBAC, SPL & simulation guardrails
│   ├── SPLUNK_INTEGRATION.md        # Splunk REST API setup & troubleshooting
│   └── detection-test-reports/
│       └── windows-bruteforce-test.md
├── reports/                         # Generated validation & investigation exports
├── simulations/                     # Safe simulation definitions & synthetic log templates
│   └── windows/
├── splunk/                          # Alert configuration templates & savedsearch references
│   └── alerts/
├── backend/
│   ├── pyproject.toml / requirements.txt
│   ├── alembic.ini
│   ├── alembic/                     # Database migrations
│   ├── app/
│   │   ├── main.py                  # FastAPI app factory, CORS, exception handlers
│   │   ├── core/                    # Config (Pydantic Settings), logging, security, auth
│   │   ├── db/                      # SQLAlchemy engine, session, Base
│   │   ├── models/                  # ORM tables
│   │   ├── schemas/                 # Pydantic request/response DTOs
│   │   ├── repositories/            # Data access layer
│   │   ├── integrations/
│   │   │   └── splunk/              # REST client, search runner, alert fetcher, SPL guard
│   │   ├── services/                # Detection, validation, simulation, incident, correlation, timeline, response, MITRE, dashboard
│   │   └── api/v1/                  # Versioned REST routers
│   └── tests/                       # Unit, API, DB, mock-Splunk, and security tests
└── frontend/
    ├── package.json
    ├── vite.config.ts
    ├── tsconfig.json
    └── src/
        ├── api/                     # Typed API client & error handling
        ├── components/              # Layout, sidebar, tables, badges, empty/error states
        ├── pages/                   # Dashboard, Detections, Validation, Simulations, Incidents, MITRE, Settings
        └── types/                   # TypeScript interfaces matching backend schemas
```

---

## 4. Backend Modules & Responsibilities

### 4.1 Configuration & Security (`core/`)
- **Settings:** `pydantic-settings` loading from `.env` (Splunk URL, auth method/token or username/password, verify TLS flag defaulting to `True`, default index, timeouts, JWT secret, CORS origins). Secrets are masked in logs and never returned by API endpoints.
- **Auth & RBAC (Local Prototype):** Token-based authentication (JWT) with hashed local passwords (`argon2` or `bcrypt` via `pwdlib`/`passlib`) and roles (`admin`, `detection_engineer`, `analyst`, `viewer`) so sensitive actions (Splunk search execution, running simulations, approving response actions, editing detections) are gated and attributed.
- **Audit Logging:** Immutable `audit_logs` table capturing actor, action, target resource, outcome, timestamp, and safe metadata.
- **SPL Safety Guardrails:**
  - Never allow unauthenticated SPL execution.
  - Only execute stored/approved detection queries or strictly parameterized templates by default; block dangerous SPL commands (`| delete`, `| script`, `| outputlookup` overwrites, `| collect`, `| sendemail`, REST mutations) via an allowlist/denylist validator before dispatching to Splunk.

### 4.2 Splunk Integration (`integrations/splunk/`)
- Uses Splunk Enterprise REST API (`https://<host>:8089`) over `httpx` with configurable timeout, retry on transient network issues, and TLS verification enabled by default (supporting custom CA bundle path for self-signed lab certs instead of blind `verify=False`).
- **Capabilities:**
  - `check_health()`: verifies connectivity, authentication, Splunk version, and target index accessibility.
  - `run_search(spl, earliest, latest, max_results)`: creates a `/services/search/jobs` job, polls status until done/failed/timeout, fetches JSON results.
  - `get_triggered_alerts()`: reads `/services/alerts/fired_alerts` and saved searches safely.
- **Explicit Failure Classification:** Distinguishes `splunk_unreachable`, `auth_failed`, `tls_error`, `query_malformed`, `timeout`, and `ok`.

### 4.3 Detection Management (`detections`)
- Core entity fields: `detection_id` (e.g., `SENTINELX-WIN-001`), `name`, `description`, `platform`, `category`, `spl_query`, `severity`, `mitre_tactic`, `mitre_technique`, `author`, `version`, `status` (`draft`, `enabled`, `disabled`, `deprecated`), `false_positive_considerations`, `required_telemetry`, `known_limitations`, `created_at`, `updated_at`.
- **Versioning:** `detection_versions` table snapshots SPL, severity, and metadata on edits.
- **Sync / Import / Export:** Safely imports `.spl` files and `mitre/attack-mapping.csv` with path-traversal protection and schema validation; exports clean `.spl` + JSON/YAML bundles.

### 4.4 Detection Validation Engine (`validation`)
- Evaluates detections via structured test definitions (`positive`, `negative`, `threshold`, `boundary`, `regression`) with prerequisites, expected alert outcome, and assertion rules (e.g., `min_matches`, `max_matches`, `expected_fields`, `expected_severity`).
- **Outcome Taxonomy (strictly separated):**
  - `PASS` — Actual outcome matches expected behavior (e.g., 3 failed logins triggered alert; 2 did not).
  - `FAIL` — Search ran and telemetry existed, but detection outcome violated expectations (missed true positive or fired on negative test).
  - `DATA_UNAVAILABLE` — Expected telemetry was not found in Splunk within the test window.
  - `SPLUNK_UNREACHABLE` — Splunk host/API could not be reached or authentication failed.
  - `EXECUTION_ERROR` — Prerequisites unmet, malformed SPL, or timeout.
- Captures execution duration, detection latency (when timestamps allow), evidence summary, and failure reason.

### 4.5 Controlled Security Simulation (`simulations`)
- Supports safe, non-destructive scenarios:
  1. **Synthetic Log Replay / HEC or Indexed Test Event Injection** (explicitly tagged `sentinelx_simulated=true` / dedicated test index so simulated evidence is never confused with real host compromise).
  2. **Benign Lab Scenarios** (e.g., controlled Windows `4625` test-account attempts, benign PowerShell `-EncodedCommand` echo tests, Linux failed SSH test-user attempts, Sysmon benign process creation like `whoami`/`hostname`).
- Safety controls: no real malware, no credential dumping, no destructive commands, explicit confirmation flag required for any external/lab host execution, and strict separation of `is_simulated = true` on all resulting records.

### 4.6 Incident Management, Explainable Correlation & Timeline (`incidents`, `correlation`, `timeline`)
- **Incidents:** Created from validated Splunk alerts or analyst-selected events. Tracks `incident_id`, `title`, `severity`, `status` (`new`, `investigating`, `contained`, `resolved`, `closed`), `source_alert`, `host`, `user`, `source_ip`, `mitre_mappings`, `resolution_details`, notes, evidence attachments (references/hashes/raw event excerpts—never fabricated), linked detections, and linked test results.
- **Explainable Correlation Engine:** Configurable rules matching across `host`, `user`, `source_ip`, `process`, `detection_id`, within a configured `time_window`. Every correlation record persists a human-readable explanation: matched fields, rule name, time window used, shared entities, and correlation strength—never treating a shared IP alone as proof of malicious activity.
- **Chronological Timeline:** Merges incident events with strict distinction among:
  1. `telemetry_timestamp` (original event `_time` from endpoint/Splunk),
  2. `ingestion_timestamp` (Splunk `_indextime` / SentinelX fetch time),
  3. `incident_timestamp` (incident creation/note/action time).
  Missing timestamps remain `null` / `"unavailable"` and are never invented.

### 4.7 Approval-Gated Response Simulator (`responses`)
- Supports `simulated_account_lock`, `simulated_host_isolation`, `simulated_ip_block`, `simulated_escalation`, and `simulated_evidence_collection`.
- Workflow: Analyst requests action with `reason` -> enters `pending_approval` -> separate approval step (admin/senior analyst) -> executes **simulation only**, recording audit trail and clearly labeling output as simulated (`no external system state was modified`).

### 4.8 MITRE ATT&CK & Dashboard (`mitre`, `dashboard`)
- Validates `mitre/attack-mapping.csv`, links detections in DB, and computes technique/tactic coverage strictly from enabled/mapped detections.
- Dashboard aggregates real SQLite counts + live/cached Splunk connectivity status + optional clearly badged Demo Mode (only when explicitly toggled, never mixed with real telemetry).

---

## 5. Database Entity Overview (SQLite + Alembic)

Core tables:
- `users` (local auth & RBAC roles)
- `detections` & `detection_versions`
- `mitre_mappings`
- `detection_test_cases` & `detection_test_runs`
- `simulation_scenarios` & `simulation_runs`
- `incidents`, `incident_events`, `incident_notes`, `incident_evidence`
- `correlation_groups` (with JSON explanation payload)
- `response_simulations` (request, approval, execution, audit)
- `audit_logs`

---

## 6. Frontend Architecture (React + TypeScript + Vite)

- **Design System:** Dark SOC theme by default, high-contrast accessible typography, zero gratuitous animations, explicit loading / error / empty states on every view.
- **Navigation:** Persistent sidebar (`Dashboard`, `Detections`, `Validation`, `Simulations`, `Incidents`, `MITRE ATT&CK`, `Audit & Settings`).
- **Real API Binding:** Every action button maps to a tested FastAPI endpoint; zero mock/hardcoded production charts (optional Demo Mode clearly isolated with a visible banner if enabled).
