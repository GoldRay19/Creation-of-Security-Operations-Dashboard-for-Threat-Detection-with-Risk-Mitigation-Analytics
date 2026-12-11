# SentinelSOC — AI-Assisted Threat Detection Dashboard

A single-origin Flask SOC application. The same Render web service serves the frontend and REST API.

## Included
- Analyst registration/login with password hashing and secure HTTP-only SameSite session cookies.
- SQLite database with a Render persistent disk.
- Overview metrics, event activity, severity distribution and searchable incident queue.
- Explainable detection rules for password spraying, suspicious PowerShell, privilege escalation, data movement, critical vulnerabilities, reconnaissance and suspicious domains.
- Risk scores, confidence estimates, severity classification, response recommendations and MITRE ATT&CK technique mapping.
- Manual JSON event ingestion, CSV import (up to 500 rows), incident status workflow, audit trail and CSV export.
- Clearly marked seeded demo events.

## Local run
```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python app.py
```
Open http://localhost:10000 and create an analyst account.

## Deploy to Render (one URL)
1. In Render select **New → Blueprint**, connect this repository and apply `render.yaml`.
2. The Blueprint creates the Flask web service, generated `SECRET_KEY` and 1 GB persistent disk at `/var/data`.
3. Optional: set `BOOTSTRAP_ADMIN_EMAIL` and `BOOTSTRAP_ADMIN_PASSWORD` in the Render service environment before deployment to provision an admin account. Use a strong unique secret.
4. Deploy. Frontend, API and `/health` are all served on the same Render URL.

## API
- Public: `GET /health`, `GET /api/auth/me`, `POST /api/auth/register`, `POST /api/auth/login`.
- Authenticated: `POST /api/auth/logout`, `GET /api/dashboard`, `GET /api/events`, `POST /api/events`, `POST /api/events/import`, `PATCH /api/events/:id`, `GET /api/intelligence`, `GET /api/audit`, `GET /api/reports/export`.
- Event JSON requires `event_type`, `source_ip`, `message`; optional fields: `username`, `asset`, `source`, `failed_attempts`, `bytes_out`.

## Scope and production notes
This is an analyst-assistance prototype, not an endpoint agent or autonomous containment product. It analyzes seeded demonstration events and logs explicitly submitted by an authorized user; it does not monitor a real network, block IPs, patch hosts, or independently verify threat indicators. Detection rules and MITRE mappings are heuristic, explainable starting points, not a validated ML model. External CISA KEV/NVD/TI feeds, calibrated ML training, rate limiting, MFA/SSO, tenant isolation, retention controls and a managed production database require further integration and validation. Do not upload secrets or logs you are not authorized to process.
