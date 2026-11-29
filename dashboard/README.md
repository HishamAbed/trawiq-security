# TRAWIQ Security SOC Dashboard

The current SOC dashboard is served by the FastAPI backend. It is not a separate unauthenticated static application.

## Start locally (Windows PowerShell)

### Terminal 1 — backend

```powershell
cd E:\\TRAWIQ-Security\\backend
python -m pip install -r requirements.txt
python -m alembic upgrade head
python -m uvicorn main:app --host 127.0.0.1 --port 8000
```

Open `http://127.0.0.1:8000/`, sign in with the configured operator account, and open the SOC dashboard.

### Terminal 2 — live sensor

From the repository root:

```powershell
cd E:\\TRAWIQ-Security
$line = Get-Content .\\backend\\.env |
  Where-Object { $_ -match '^INGEST_API_KEY=' } |
  Select-Object -Last 1
if (-not $line) { throw "INGEST_API_KEY is missing from backend/.env" }
$env:TRAWIQ_INGEST_API_KEY = $line.Substring("INGEST_API_KEY=".Length)
python main.py live-ml --backend-url http://127.0.0.1:8000
```

Keep the sensor process running. It sends an authenticated heartbeat and packet telemetry every two seconds and reports the adapters Scapy discovers on that machine. The dashboard's interface selector is enabled only while the latest heartbeat is no older than 30 seconds. Choosing a capture-capable adapter sends the change request automatically; the agent applies it on its next heartbeat.

The **Live Packets** monitor displays real packets captured by the selected adapter: session packet/byte totals, average packets per second, last packet time, direction, source/destination IPs and ports, protocol, and packet size. The table polls the backend every two seconds and supports IP/port search and protocol filters. The sensor sends only packet-header metadata; it does not send packet payloads. The table retains the most recent 100 packet headers per sensor.

On Windows, live capture requires Npcap and suitable permissions. Run PowerShell as Administrator when the capture driver requires elevation. The sensor can only capture traffic visible to the selected adapter; selecting Wi-Fi does not make the laptop see every device's unicast traffic on the access point.

## Dashboard status meanings

- **SENSOR ONLINE** — a sensor heartbeat arrived within the last 30 seconds.
- **SENSOR OFFLINE** — the sensor has not checked in recently; adapter changes are disabled until it reconnects.
- **INTERFACE SWITCH PENDING** — the server recorded the requested adapter and is waiting for the running agent to acknowledge it.
- **FLOW FEED IDLE** — no completed bidirectional flows have been stored yet. This is separate from sensor heartbeat status.

The Live Packets monitor displays individual observed packet headers. The separate Live Traffic table displays completed bidirectional flows; a flow appears after the flow manager closes it (for example, TCP termination or an idle timeout). Thus the packet monitor can be active while the completed-flow feed is still idle.

## Security and deployment

The dashboard, operator APIs, and API documentation are protected by a signed operator session. Sensor heartbeat and telemetry ingestion use the separate `INGEST_API_KEY` header. The current prototype uses one shared sensor-ingestion key and one configured operator account; it does not yet provide tenant isolation or per-customer sensor credentials. Do not expose it as a multi-customer production SOC until those controls are implemented.

`dashboard/server.py` is a legacy local helper and is not the supported startup path for the current authenticated dashboard.
