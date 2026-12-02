# TRAWIQ Security — Backend & Alert Engine

Backend API and Alert Engine for the **TRAWIQ Security Network Intrusion Detection System (NIDS)**.

## Responsibilities

- Receive and persist normalized Network Flow Records (`POST /api/v1/flows`).
- Receive and persist Rules Detection events (`POST /api/v1/detections/rules`) and ML Detection results (`POST /api/v1/detections/ml`).
- Evaluate detection events in an independent **Alert Engine** service.
- Conservatively correlate compatible Rules and ML events on the same flow and attack type.
- Provide REST APIs for alert listing, filtering, inspection, status updates, and database-derived dashboard statistics.

## Folder Structure

```text
backend/
├── main.py
├── requirements.txt
├── .env.example
├── README.md
├── alembic.ini
├── alembic/
│   ├── env.py
│   ├── script.py.mako
│   └── versions/
│       ├── 0001_initial_schema.py
│       ├── 0002_drop_duplicate_unique_indexes.py
│       ├── 0003_sensor_registry.py
│       └── 0004_live_packet_telemetry.py
├── app/
│   ├── main.py
│   ├── api/
│   │   ├── deps.py
│   │   └── routes/
│   │       ├── health.py
│   │       ├── flows.py
│   │       ├── detections.py
│   │       ├── alerts.py
│   │       ├── dashboard.py
│   │       └── sensors.py
│   ├── core/
│   │   ├── config.py
│   │   └── logging.py
│   ├── db/
│   │   ├── base.py
│   │   ├── session.py
│   │   └── models/
│   │       ├── flow.py
│   │       ├── detection_event.py
│   │       ├── sensor.py
│   │       └── alert.py
│   ├── schemas/
│   │   ├── common.py
│   │   ├── flow.py
│   │   ├── detection.py
│   │   ├── sensor.py
│   │   ├── alert.py
│   │   └── dashboard.py
│   └── services/
│       ├── ingestion.py
│       ├── alert_engine.py
│       └── dashboard.py
├── docs/
│   └── API_CONTRACTS.md
└── tests/
    ├── conftest.py
    ├── test_health.py
    ├── test_flows.py
    ├── test_detections.py
    ├── test_alert_engine.py
    ├── test_alerts.py
    ├── test_dashboard.py
    ├── test_sensors.py
    └── test_migrations.py
```

## Prerequisites

- Python 3.11+ (tested on Python 3.14)
- SQLite for a single-machine local demo; PostgreSQL 14+ is recommended for shared deployments.

## Setup & Installation

From the `backend/` directory:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

## Configuration

Copy `.env.example` to `.env` inside `backend/` and configure `DATABASE_URL`:

```powershell
Copy-Item .env.example .env
```

The supplied `.env.example` uses a local SQLite database. Copy it to `.env`, then set a unique `ADMIN_PASSWORD` (16+ characters), `SESSION_SECRET` (32+ characters), and `INGEST_API_KEY` (32+ characters) before starting the API. Generate random values with `python -c "import secrets; print(secrets.token_urlsafe(48))"`. Never commit the real `.env` file.

Key environment variables:
- `APP_ENV`: `development`, `test`, or `production` (production requires PostgreSQL plus strong authentication and sensor secrets).
- `DATABASE_URL`: SQLAlchemy URL. Local default: `sqlite:///./trawiq_dev.db`. For shared deployments, use PostgreSQL, e.g. `postgresql+psycopg://postgres:postgres@localhost:5432/trawiq_nids`.
- `ADMIN_USERNAME` / `ADMIN_PASSWORD`: one authorized SOC operator account; use a unique password of at least 16 characters.
- `SESSION_SECRET`: random signing secret of at least 32 characters for HttpOnly browser sessions.
- `INGEST_API_KEY`: separate random key of at least 32 characters for trusted live sensors; send it in `X-TRAWIQ-INGEST-KEY`.
- `SESSION_DURATION_SECONDS`: browser session lifetime (default 8 hours).
- `TEST_DATABASE_URL`: Optional PostgreSQL URL for PostgreSQL integration tests.
- `MAX_FLOW_BATCH_SIZE`: Maximum flows per `POST /api/v1/flows` request (default `1000`).
- `MAX_DETECTION_BATCH_SIZE`: Maximum events per detection batch (default `500`).
- `ML_REQUIRE_EXPLICIT_DECISION`: When `true` (default), ML predictions without an explicit attack decision are stored without generating an alert.
- `ML_CONFIDENCE_THRESHOLD`: Optional threshold (`0.0`–`1.0`) used only when `ML_REQUIRE_EXPLICIT_DECISION=false`.

## Database Migrations

Run Alembic migrations from `backend/`:

```powershell
alembic upgrade head
```

To roll back the initial migration:

```powershell
alembic downgrade base
```

## Running the Server

From `backend/`:

```powershell
uvicorn main:app --host 0.0.0.0 --port 8000 --reload
```

Open `http://localhost:8000/` for the TRAWIQ operator login. The dashboard and all dashboard APIs require a valid signed session cookie. Swagger and ReDoc are also protected.

## Running Tests

Isolated SQLite tests run without requiring a live PostgreSQL instance:

```powershell
pytest
```

To also run PostgreSQL integration tests, set `TEST_DATABASE_URL` and run:

```powershell
$env:TEST_DATABASE_URL="postgresql+psycopg://postgres:postgres@localhost:5432/trawiq_nids_test"
pytest
```

## API Endpoint Summary

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/health` | Application liveness check |
| `GET` | `/health/ready` | Database connectivity readiness check |
| `POST` | `/auth/login` | Username sign-in for admin or customer (`account_type`); sets an HttpOnly session cookie |
| `GET` | `/auth/me` | Current authenticated operator (session required) |
| `POST` | `/auth/logout` | Clear the current browser session |
| `POST` | `/api/v1/flows` | Batch ingest normalized network flows (sensor API key required) |
| `POST` | `/api/v1/detections/rules` | Ingest Rules Detection events (sensor API key required) |
| `POST` | `/api/v1/detections/ml` | Ingest ML Detection results (sensor API key required) |
| `GET` | `/api/v1/alerts` | List/filter/paginate/sort alerts |
| `GET` | `/api/v1/alerts/{alert_id}` | Get alert details and correlated evidence |
| `PATCH` | `/api/v1/alerts/{alert_id}` | Update alert status (`new`, `investigating`, `resolved`, `false_positive`) |
| `GET` | `/api/v1/dashboard/stats` | Database-derived alert statistics |
| `GET` | `/api/v1/dashboard/activity` | Recent persisted network flows and rule/ML predictions |
| `POST` | `/api/v1/sensors/heartbeat` | Sensor heartbeat, adapters, packet counters and recent packet headers (sensor API key required) |
| `GET` | `/api/v1/sensors` | List registered sensors and their available adapters |
| `PATCH` | `/api/v1/sensors/{sensor_id}/interface` | Request a capture adapter change; only recently online sensors can be controlled |

See [API_CONTRACTS.md](docs/API_CONTRACTS.md) for full provisional request/response schemas and integration assumptions.


## Connect live Wi-Fi capture to the backend

Start the API after copying `.env.example` to `.env` and running migrations. From the repository root, enable ingestion when starting live ML:

```powershell
python main.py live-ml --interface "Wi-Fi" --backend-url http://127.0.0.1:8000
```

Set `$env:TRAWIQ_INGEST_API_KEY` to the same secret as `INGEST_API_KEY` in the backend environment before starting live capture. Each completed flow and its V4 prediction are sent with the dedicated `X-TRAWIQ-INGEST-KEY` header. Non-BENIGN ML predictions are stored as **unconfirmed** detection events by default; they do not create attack alerts unless a trusted source supplies an explicit attack decision. The dashboard's Live Network Activity section displays persisted flows and predictions separately from alerts.

The live capture process still requires Npcap and suitable Windows permissions. It only sees traffic visible to the selected adapter. When connected to the backend, the agent reports its available adapters and packet telemetry every two seconds. An authenticated dashboard operator can choose Wi-Fi, Ethernet, or another capture-capable adapter; the selection change is submitted automatically and the sensor applies it on its next heartbeat. The backend rejects adapter-control requests for sensors whose latest heartbeat is older than 30 seconds. The selected machine retains a stable sensor ID in the current user profile (or uses `TRAWIQ_SENSOR_ID` when configured). The heartbeat includes per-session packet/byte counters, packets-per-second and bytes-per-second rates, the last-packet timestamp, and up to 100 recent packet-header summaries. Packet payloads are not transmitted by the live packet monitor.

The current implementation is a single-operator development prototype: sensors share one ingestion key, the sensor registry and telemetry are not tenant-isolated, and flow/detection records are not yet scoped to a customer. It must not be deployed as a multi-customer service without tenant-aware identity, per-sensor credentials, and tenant-scoped data access.
