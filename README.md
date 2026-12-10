# SentinelX – Detection Engineering & Incident Investigation Platform

SentinelX is a cybersecurity engineering platform that extends **Splunk Enterprise** with structured detection lifecycle management, automated detection validation, controlled security simulations, evidence-based incident investigation, explainable correlation, chronological timelines, and approval-gated response simulation.

> **SIEM Boundary:** Splunk Enterprise remains the primary SIEM responsible for collecting, indexing, searching, and alerting on security telemetry. SentinelX augments detection engineering and SOC investigation workflows; it does not replace Splunk.

---

## Project Objectives

- Develop, version, and validate custom security detection rules using Splunk Search Processing Language (SPL).
- Collect and analyze Windows and Linux security telemetry via Splunk Enterprise.
- Simulate controlled, benign scenarios and synthetic log replays to validate rules safely.
- Map detections to MITRE ATT&CK and measure verified technique coverage.
- Investigate incidents using explainable multi-signal correlations and 3-layer chronological timelines.
- Practice dual-control containment workflows through a simulation-only response engine.

---

## Lab & Technology Stack

- **SIEM:** Splunk Enterprise (REST API `:8089` & optional HEC `:8088`)
- **Lab Topology:** Physical Windows host (Splunk Enterprise), Windows 11 VM (Splunk Universal Forwarder), Kali Linux VM (controlled security testing)
- **Backend:** Python, FastAPI, Pydantic v2, SQLAlchemy 2.x, SQLite, Alembic, Pytest
- **Frontend:** React, TypeScript, Vite (dark SOC theme)
- **Detection Rules:** Splunk SPL (`detections/windows/`, `detections/linux/`)

---

## Implemented Capabilities

- **Detection Management:** CRUD, versioning, enable/disable, config & SPL safety validation, JSON/YAML import & export, canonical sync with `detections/` and `mitre/attack-mapping.csv` (`SENTINELX-WIN-001`, `SENTINELX-WIN-002`, `SENTINELX-LIN-001`).
- **Splunk Enterprise Integration:** Health & index connectivity checks, TLS-verified REST search job execution for approved rules, parameterized event queries, and fired alert retrieval.
- **Detection Validation Engine:** Positive, negative, threshold, boundary, and regression test evaluation explicitly distinguishing `PASS`, `FAIL`, `DATA_UNAVAILABLE`, `SPLUNK_UNREACHABLE`, and `EXECUTION_ERROR`, plus detection latency and Markdown report exports.
- **Controlled Security Simulation:** Pre-approved benign scenarios (`SIM-WIN-4625`, `SIM-WIN-4625-NEG`, `SIM-WIN-SYSMON-001`, `SIM-WIN-PS-001`, `SIM-WIN-CMD-001`, `SIM-LIN-SSH-001`) with mandatory confirmation gates, strict `sentinelx_simulated=true` tagging, and optional Splunk HEC replay.
- **Incident Investigation, Correlation & Timeline:** Splunk alert ingestion, status workflow, notes, evidence attachments, 3-layer chronological timelines (`telemetry_timestamp`, `ingestion_timestamp`, `incident_timestamp`), and explainable correlation that refuses IP-only false conclusions by default.
- **Response Simulator & Security Controls:** Simulation-only containment (`pending_approval` -> dual-control `approved` -> `simulated_executed`), Argon2 + JWT auth, RBAC, login rate limiting, secret redaction, and full `audit_logs`.
- **SOC Web UI:** React + TypeScript dark-theme interface wired to all backend APIs, including an isolated, clearly labeled optional Demo Mode.

---

## Windows Quickstart

See [Windows Local Setup & Verification](docs/SETUP_WINDOWS.md) for full instructions.

```powershell
# 1. Backend setup (from d:\projects\SentinelX)
py -3.13 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r backend\requirements-dev.txt
Copy-Item .env.example .env

Set-Location backend
alembic upgrade head
python -m app.cli create-user --username admin --email admin@sentinelx.local --role admin
python -m app.cli sync-repo
uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

In a second PowerShell terminal:
```powershell
Set-Location frontend
npm install
npm run dev
```

Open `http://127.0.0.1:5173`.

---

## Documentation Index

- [Project Audit](docs/PROJECT_AUDIT.md)
- [Target Architecture](docs/ARCHITECTURE.md)
- [Phased Implementation Plan](docs/IMPLEMENTATION_PLAN.md)
- [Windows Local Setup & Verification](docs/SETUP_WINDOWS.md)
- [Splunk Integration Guide](docs/SPLUNK_INTEGRATION.md)
- [Detection Authoring Guide](docs/DETECTION_AUTHORING.md)
- [Detection Testing Guide](docs/DETECTION_TESTING.md)
- [Incident Investigation Guide](docs/INCIDENT_INVESTIGATION.md)
- [Security Architecture & Threat Model](docs/SECURITY.md)
- [Troubleshooting & Known Limitations](docs/TROUBLESHOOTING.md)
- [Manual Brute-Force Test Report](docs/detection-test-reports/windows-bruteforce-test.md)

---

This is an educational cybersecurity engineering project. All attack simulations are intended for controlled lab environments and authorized testing only.
