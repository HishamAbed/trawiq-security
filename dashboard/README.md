# TRAWIQ Security Dashboard

A lightweight Vite dashboard for the existing FastAPI backend. It does not
mock alert data: statistics and alert rows are loaded from the backend API.

## Requirements

- Node.js 18+
- TRAWIQ backend running on `http://127.0.0.1:8000`

## Run locally

Terminal 1 — start the backend using the instructions in `backend/README.md`.

Terminal 2:

```powershell
cd dashboard
npm install
npm run dev
```

Open `http://127.0.0.1:5173`.

Vite proxies `/health` and `/api/*` to the backend. Set
`TRAWIQ_API_TARGET` if the backend uses another local address:

```powershell
$env:TRAWIQ_API_TARGET = "http://127.0.0.1:8000"
npm run dev
```

## Features

- Backend connection status.
- Total, new, and last-24-hour alert counters.
- Severity and workflow status distributions.
- Recent alert list with severity/status filters.
- Alert workflow status updates through the backend PATCH endpoint.

## Production note

The development proxy is not a production reverse proxy. Deploy the built
`dist/` directory behind the same-origin web server or configure a trusted
reverse proxy to forward `/api/*` and `/health` to the FastAPI service.
Do not expose the backend database directly to the browser.

## Build

```powershell
npm run build
npm run preview
```
