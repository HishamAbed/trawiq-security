# TRAWIQ Live TCP SYN-Flood Alert Demo

This demo sends a real rule-based detection event through the existing sensor
credential boundary and backend Alert Engine. It does not create a mock alert.

## Requirements

- A running TRAWIQ FastAPI backend with the current database migrations applied.
- A registered/paired sensor credential for the tenant, or the legacy ingest
  key for a single-tenant development setup.
- Npcap installed on Windows and the capture process running with the required
  packet-capture permissions.
- The V4 model artifacts available locally, because `live-ml` loads the model
  when it starts.
- A controlled lab with two VMs or hosts that you own.

## Configure PowerShell

Prefer the per-sensor credential:

```powershell
$env:TRAWIQ_BACKEND_URL = "https://<your-fastapi-backend-host>"
$env:TRAWIQ_SENSOR_KEY = "<paired-sensor-credential>"
```

For a legacy single-tenant development backend only, use:

```powershell
$env:TRAWIQ_BACKEND_URL = "http://127.0.0.1:8000"
$env:TRAWIQ_INGEST_API_KEY = "<development-ingest-key>"
```

Do not use plain HTTP for a remote backend. The client rejects remote HTTP
because sensor credentials must be protected in transit.

## Start live capture

Run from the repository root:

```powershell
py -3.14 main.py live-ml --interface "Wi-Fi" --backend-url $env:TRAWIQ_BACKEND_URL
```

Replace `Wi-Fi` with the exact adapter name printed by the interface inventory.
Keep this process running. Confirm that the output says backend ingestion is
enabled and that the sensor heartbeat is confirmed.

## Trigger the rule in an isolated lab

The default rule uses the same constants as the offline TCP analyzer:

- At least 30 distinct initial TCP SYN attempts to one destination IP.
- Within a rolling 1-second window.
- At least 50% of the mature attempts must still have an incomplete TCP
  three-way handshake.
- A 250 ms grace period is allowed for ordinary handshakes to complete.

Generate the test traffic only between lab systems that you own and control.
Do not direct high-rate traffic at public hosts, production systems, or networks
without explicit authorization. Keep the test bounded to the stated threshold.

When the rule qualifies, the console prints `[LIVE RULE ALERT]` and the backend
response includes the number of alerts created and their IDs.

## Verify the result

1. Open the TRAWIQ SOC dashboard using a user account for the same tenant as
   the paired sensor.
2. Refresh the Alerts view and locate the new `TCP SYN Flood` alert.
3. Confirm the source/destination IPs, HIGH severity, timestamp, and evidence
   fields (`syn_attempts`, `incomplete_handshakes`, and
   `incomplete_ratio`).
4. The Detections view should also show the persisted rule event.

## Local tests

From the repository root:

```powershell
py -3.14 -m pytest -q tests/test_live_tcp_rule_detector.py tests/test_backend_ingest.py
```

Then run the complete root and backend test suites before merging:

```powershell
py -3.14 -m pytest -q tests
Set-Location backend
py -3.14 -m pytest -q
```

A passing unit test suite verifies the detector and payload contract. It does
not replace the final authenticated integration test against the deployed
backend, database, sensor credential, and dashboard.
