# TRAWIQ Backend-Owned TCP SYN-Flood Alert Demo

The Sensor Agent is a passive collector. It captures packet headers and sends
telemetry to TRAWIQ Security; the backend performs the TCP SYN-flood analysis,
creates the detection event, and asks the Alert Engine to persist the SOC alert.
The agent does not classify traffic or submit security events.

## Requirements

- Deploy the backend changes from this branch to the existing TRAWIQ backend.
- Apply no database migration for this detector; it uses the existing sensor and
  detection-event tables.
- Pair the installed Sensor Agent with the same customer tenant used by the
  dashboard.
- Install Npcap and run the agent with the required packet-capture permissions.
- Use an isolated lab with hosts or VMs that you own and control.

## Data path

1. The installed EXE captures packets and decodes header metadata only.
2. Every heartbeat sends packet summaries, including TCP flags and sequence /
   acknowledgment numbers, to `POST /api/v1/sensors/heartbeat`.
3. TRAWIQ Security stores the packet window and evaluates the SYN-flood rule
   inside the backend.
4. A qualifying detection is persisted through the backend Rules ingestion
   service and Alert Engine.
5. The dashboard displays the generated alert and its evidence.

The current rule requires at least 30 distinct initial SYN attempts to one
destination within a rolling one-second window, with at least 50% of mature
attempts missing a completed three-way handshake after a 250 ms grace period.
The backend keeps a bounded window of up to 1000 header summaries per sensor.
Packet payload bytes are not transmitted.

## Verify the result

1. Start the installed Sensor Agent and confirm its heartbeat is online.
2. Open the TRAWIQ dashboard for the same tenant.
3. In an isolated, authorized lab, generate a bounded SYN-flood test that meets
   the rule threshold. Do not target public or production systems.
4. Open Alerts and locate the backend-generated `TCP SYN Flood` alert.
5. Review severity, source/destination IPs and ports, timestamp, recommended
   action, and evidence fields including SYN attempts and incomplete-handshake
   ratio.
6. Confirm the alert appears without the Sensor Agent generating a local rule
   event.

## Validation

Run the backend unit tests, including:

```powershell
py -3.14 -m pytest -q backend/tests/test_sensor_detection.py backend/tests/test_sensors.py
```

Run the complete backend suite before release. A passing unit suite does not
replace the authenticated end-to-end test against the deployed backend,
database, paired EXE, and dashboard.
