# PhishShield 3.0: Architecture, Audit & Security Report

## Phase 1 — Existing Project Audit Summary
- **Core Stack Preserved:** FastAPI + SQLAlchemy (SQLite `data/firewall_zero.db`), 3 ML models (`model1_url_mlp.joblib`, `model2_qr_4class_mlp.joblib`, `model3_nlp_spam.joblib`), offline OpenCV/pyzbar QR engine, and hard inert safety guards (`ALLOW_LIVE_NETWORK_FETCH = False`).
- **Key Gaps Remediated in 3.0:**
  - Added RBAC authentication, PBKDF2-SHA256 password hashing, revocable sessions, 5-attempt account lockout, and audit logging.
  - Added additive SQLite migrations (`app/db/migrations.py` tracked via `schema_migrations`).
  - Removed synthetic fallback trend buckets from `app/api/metrics.py` — all charts now reflect 100% real DB records.
  - Hardened middleware: security headers (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `X-Request-ID`), sliding-window rate limiter, centralized exception handler, and `allow_credentials=False` CORS safety.
  - Added enterprise SOC domains under `/api/v3/*` while retaining full backward compatibility with all `/api/*` endpoints.

## New Enterprise Modules (`/api/v3/*`)
1. **Authentication & RBAC** (`app/api/auth.py`, `app/core/security.py`): Login/logout, `/me`, password change, user admin, lockout policy.
2. **Threat Intelligence** (`app/api/threat_intel.py`): Offline TI feed, enrichment (`domain`, `url`, `ip`, `sha256`, `email`), CSV/JSON import & export.
3. **SOC Case Management** (`app/api/cases.py`): Cases, ownership, SLA deadlines (4h/12h/24h/72h), overdue detection, escalation, notes.
4. **Digital Forensics Evidence Vault** (`app/api/evidence.py`): Safe file storage under `data/vault/`, SHA-256 integrity verification, chain-of-custody logs, export.
5. **Intelligent Alert Management** (`app/api/alerts.py`): Risk-prioritized queue, grouping, lifecycle status, deduplication.
6. **SOAR Automation** (`app/api/soar.py`): Simulation mode, approval-gated high-impact live playbooks, automated evidence snapshots, rollback.
7. **Security Analytics & Global Search** (`app/api/analytics.py`): Real DB posture score, severity distributions, entity leaderboard, analyst workload, `/api/v3/search`.
8. **Notification Center** (`app/api/notifications.py`): Read/unread states, SLA breach checks, live SSE updates.
9. **Audit Logs** (`app/api/audit.py`): Filterable, paginated security audit trail.

## Hard Offline Safety Rules (Unchanged)
- `ALLOW_LIVE_NETWORK_FETCH = False`
- Zero live HTTP/DNS fetches on suspicious URLs
- Local inert JSON redirect-map shortener resolution
- Offline QR decoding and static landing-page sandbox snapshots
