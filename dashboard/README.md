# TRAWIQ Security Dashboard

A lightweight, dependency-free SOC dashboard for the TRAWIQ FastAPI backend.

## Features
- Alert totals, new-alert count, and alerts created in the last 24 hours.
- Recent captured network flows and ML/rule prediction events.
- Severity and status summaries.
- Filterable alert list, alert detail inspection, and workflow status updates.
- Manual refresh and optional 30/60-second refresh.
- Responsive layout; no Node.js build step is required.

## Run locally (Windows PowerShell)

Terminal 1 — start the backend using backend/README.md. From the backend/ directory:

    uvicorn main:app --host 127.0.0.1 --port 8000

Terminal 2 — from the repository root:

    python dashboard/server.py

Open http://127.0.0.1:5500 in the browser. The dashboard server serves this folder and proxies /api/* and /health* requests to http://127.0.0.1:8000, avoiding browser CORS configuration for local development.

If the backend uses a different local port:

    python dashboard/server.py --backend http://127.0.0.1:8010

The dashboard binds to loopback only by default and rejects non-loopback bind addresses. Do not expose this development server to an untrusted network. The backend API currently has no dashboard authentication layer; run it only in a trusted local development environment.

## API endpoints used
- GET /api/v1/dashboard/stats?recent_limit=10
- GET /api/v1/dashboard/activity?limit=20
- GET /api/v1/alerts?limit=25&sort_by=created_at&sort_order=desc
- GET /api/v1/alerts/{alert_id}
- PATCH /api/v1/alerts/{alert_id} with a JSON status value such as investigating.
- POST /assistant/explain (local dashboard server) for offline rule-based triage guidance.

## Limitations
- This is a read/triage interface, not a packet-capture console.
- It displays flows, predictions, and alerts persisted by the backend; it does not itself ingest PCAP files or run the ML model.
- Start live ingestion separately with `python main.py live-ml --interface "Wi-Fi" --backend-url http://127.0.0.1:8000`.
- The backend must be configured, migrated, and running before dashboard data can load.
- Status changes are sent to the backend immediately.