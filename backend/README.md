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
│       └── 0001_initial_schema.py
├── app/
│   ├── main.py
│   ├── api/
│   │   ├── deps.py
│   │   └── routes/
│   │       ├── health.py
│   │       ├── flows.py
│   │       ├── detections.py
│   │       ├── alerts.py
│   │       └── dashboard.py
│   ├── core/
│   │   ├── config.py
│   │   └── logging.py
│   ├── db/
│   │   ├── base.py
│   │   ├── session.py
│   │   └── models/
│   │       ├── flow.py
│   │       ├── detection_event.py
│   │       └── alert.py
│   ├── schemas/
│   │   ├── common.py
│   │   ├── flow.py
│   │   ├── detection.py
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

The supplied `.env.example` uses a local SQLite database so the dashboard can be started without installing PostgreSQL. Copy it to `.env`, then run migrations before starting the API.

Key environment variables:
- `APP_ENV`: `development`, `test`, or `production` (production requires a valid PostgreSQL `DATABASE_URL`).
- `DATABASE_URL`: SQLAlchemy URL. Local default: `sqlite:///./trawiq_dev.db`. For shared deployments, use PostgreSQL, e.g. `postgresql+psycopg://postgres:postgres@localhost:5432/trawiq_nids`.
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

Interactive OpenAPI / Swagger documentation is available at:
- `http://localhost:8000/docs`
- `http://localhost:8000/redoc`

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
| `POST` | `/api/v1/flows` | Batch ingest normalized network flows |
| `POST` | `/api/v1/detections/rules` | Ingest Rules Detection events |
| `POST` | `/api/v1/detections/ml` | Ingest ML Detection results |
| `GET` | `/api/v1/alerts` | List/filter/paginate/sort alerts |
| `GET` | `/api/v1/alerts/{alert_id}` | Get alert details and correlated evidence |
| `PATCH` | `/api/v1/alerts/{alert_id}` | Update alert status (`new`, `investigating`, `resolved`, `false_positive`) |
| `GET` | `/api/v1/dashboard/stats` | Database-derived alert statistics |
| `GET` | `/api/v1/dashboard/activity` | Recent persisted network flows and rule/ML predictions |

See [API_CONTRACTS.md](docs/API_CONTRACTS.md) for full provisional request/response schemas and integration assumptions.


## Connect live Wi-Fi capture to the backend

Start the API after copying `.env.example` to `.env` and running migrations. From the repository root, enable ingestion when starting live ML:

```powershell
python main.py live-ml --interface "Wi-Fi" --backend-url http://127.0.0.1:8000
```

Each completed flow and its V4 prediction are sent to the backend. Non-BENIGN ML predictions are stored as **unconfirmed** detection events by default; they do not create attack alerts unless a trusted source supplies an explicit attack decision. The dashboard's Live Network Activity section displays persisted flows and predictions separately from alerts.

The live capture process still requires Npcap and suitable Windows permissions. It only sees traffic visible to the selected adapter.
