# SentinelX — Security Architecture & Threat Model

SentinelX is designed as a security-focused SOC workbench for local/lab deployment. This document records the threat model, implemented controls, and intentional prototype trade-offs.

---

## 1. Security Controls Implemented

| Control Area | Implementation |
| --- | --- |
| **Authentication** | Local username/password authentication with Argon2 hashing (`pwdlib`), signed HS256 JWT bearer tokens (`PyJWT`) with unique `jti` claims, and persisted token revocation on `POST /api/v1/auth/logout`. No hardcoded credentials; `JWT_SECRET_KEY` is required in `APP_ENV=production`. |
| **RBAC** | 4 roles (`admin`, `detection_engineer`, `analyst`, `viewer`) enforced on API dependencies via `require_roles(...)`. |
| **Rate Limiting** | In-memory sliding-window rate limiters on `POST /api/v1/auth/login` as well as heavy Splunk (`/api/v1/splunk/*`), validation (`/api/v1/validations/cases/*/run`), and simulation (`/api/v1/simulations/scenarios/*/run`) endpoints (`HTTP 429` after configurable thresholds). |
| **Secret Management** | Splunk API tokens, passwords, and HEC tokens live in `.env` (excluded by `.gitignore`), are redacted by `redact_dict` before audit logging, and are never returned to API clients or the frontend. |
| **TLS Hygiene** | `SPLUNK_VERIFY_TLS=true` and `SPLUNK_HEC_VERIFY_TLS=true` by default, with `SPLUNK_CA_BUNDLE` support for lab CA certificates. |
| **SPL Injection & Abuse Guard** | Unauthenticated users cannot run searches. Arbitrary raw SPL is not exposed on event queries (`build_safe_event_search` uses strict regex validation and literal escaping). Dangerous SPL commands (`\| delete`, `\| script`, `\| run`, `\| outputlookup`, `\| outputcsv`, `\| collect`, `\| sendemail`, `\| rest`, `\| savedsearch`) are blocked. |
| **Simulation Safety** | Zero shell execution of user input. Simulations require `confirm_execution=true`, forbid privileged accounts (`administrator`, `root`, `system`, `krbtgt`, `admin`), require `confirm_external_target=true` for Splunk HEC, and stamp all synthetic events `sentinelx_simulated=true`. |
| **Response Simulation Gate** | Containment actions are strictly simulation-only (`is_simulated=true`), require `admin` approval before execution, and enforce dual control (an admin cannot self-approve their own request). |
| **SQL Injection Prevention** | All persistence uses SQLAlchemy 2.x ORM parameterized queries (`select`, bound parameters) with SQLite foreign keys enabled (`PRAGMA foreign_keys=ON`). |
| **HTTP Security Headers & CORS** | Explicit CORS origin allowlist (`CORS_ORIGINS`), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Referrer-Policy: strict-origin-when-cross-origin`. |
| **Audit Trail** | `audit_logs` records actor, role, action, target resource, outcome, and redacted details across auth, detections, Splunk runs, validations, simulations, incidents, correlations, and response simulations. |

---

## 2. Role-Based Access Control (RBAC) Matrix

| Capability | `viewer` | `analyst` | `detection_engineer` | `admin` |
| --- | --- | --- | --- | --- |
| View detections, MITRE, validations, simulations, incidents, dashboard | Yes | Yes | Yes | Yes |
| View audit logs | No | Yes | Yes | Yes |
| Run Splunk detections, validation tests, simulations, correlations | No | Yes | Yes | Yes |
| Create/update incidents, notes, evidence, request response simulations | No | Yes | Yes | Yes |
| Create/edit/enable/disable/import detections & seed tests/scenarios | No | No | Yes | Yes |
| Approve/reject response simulations (dual control) & create users | No | No | No | Yes |

---

## 3. Threat Model & Prototype Trade-Offs

1. **In-Memory Rate Limiter:** Chosen over Redis to keep local Windows setup simple. Trade-off: counters reset on server restart and do not share state across multiple worker processes.
2. **SQLite Local Storage:** Ideal for single-node local SOC engineering; for multi-analyst production use, migrate `DATABASE_URL` to PostgreSQL.
3. **JWT Bearer Tokens with Revocation Blocklist:** Short-lived tokens (`ACCESS_TOKEN_EXPIRE_MINUTES=60`) carry a unique `jti` claim; `POST /api/v1/auth/logout` persists the `jti` in SQLite (`revoked_tokens`) until expiry so logged-out tokens are immediately rejected with `401`.
4. **Local Network Deployment:** Intended to run bound to `127.0.0.1` or behind a TLS-terminating reverse proxy if exposed on a lab LAN.
