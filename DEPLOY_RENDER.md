# TRAWIQ Security — Render Deployment

This repository includes a Render Blueprint in `render.yaml`. Deploy only after the authentication PR has passed both root and backend tests and has been merged to the deployment branch.

## 1. Create the Render Blueprint

1. Sign in to Render and choose **New → Blueprint**.
2. Connect the GitHub repository `HishamAbed/trawiq-security`.
3. Select the branch containing the reviewed authentication changes (normally `main` after merge).
4. Render reads `render.yaml` and previews one Python web service plus one PostgreSQL database.
5. Review the resources and create the Blueprint.

## 2. Configure secrets

During the initial Blueprint creation, Render prompts for `ADMIN_PASSWORD` because it is declared with `sync: false`. Choose a unique password with at least 16 characters.

The Blueprint generates `SESSION_SECRET` and `INGEST_API_KEY` automatically. Do not paste these values into GitHub, source files, screenshots, or logs. `ADMIN_USERNAME` defaults to `admin`.

If you add a `sync: false` secret after the Blueprint already exists, Render does not prompt again; set that variable manually in the service's Environment page.

## 3. Deploy and sign in

The web service runs:

```bash
alembic upgrade head && uvicorn main:app --host 0.0.0.0 --port $PORT
```

The health check uses `/health/ready`. After Render reports a successful deployment, open the service's HTTPS `.onrender.com` URL. The root page is the TRAWIQ operator login. Use the configured `ADMIN_USERNAME` and `ADMIN_PASSWORD`.

## 4. Connect the Windows live sensor

Copy the value of `INGEST_API_KEY` from the Render web service's Environment page into the Windows terminal as an environment variable. Do not commit it.

```powershell
$env:TRAWIQ_INGEST_API_KEY = "<Render INGEST_API_KEY>"
python main.py live-ml --interface "Wi-Fi" --backend-url https://<your-render-service>.onrender.com
```

The capture process stays on the Windows machine. Render hosts the API, database, login, and dashboard; it does not capture packets from the Windows Wi-Fi adapter by itself.

## 5. Free-tier data warning

The Blueprint currently selects Render's free web-service and PostgreSQL plans for a low-cost demonstration. Render documents that a free Postgres database has a 1 GB limit, no backups, and expires 30 days after creation. Upgrade the database to a paid plan before relying on it for retained telemetry or operational use.

Free web services can also sleep when idle. This deployment is suitable for a prototype/demo, not a production SOC service with uptime or data-retention requirements.

## Security notes

- Dashboard APIs and OpenAPI documentation require an authenticated operator session.
- The browser session is signed, expiring, HttpOnly, and SameSite=Strict; the Secure flag is enabled in production.
- Sensor ingestion endpoints require the separate `X-TRAWIQ-INGEST-KEY` header.
- Remote sensor URLs must use HTTPS.
- Health endpoints are public and reveal only application/database readiness.
- The first implementation configures one operator account. Individual user accounts and role-based permissions are a separate future enhancement.
