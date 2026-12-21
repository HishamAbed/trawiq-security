# TRAWIQ Security — Provisional Backend API Contracts (v1)

> **Status:** Provisional Integration Contract (`v1`)
> **Scope:** `backend/` ingestion, alert management, and dashboard APIs.

## 1. Purpose & Repository Context

At the time of backend implementation, no shared `PROJECT_CONTRACT.md`, `ARCHITECTURE.md`, or `contracts/` directory existed in the repository:
- `preprocessing/feature_extraction.py` exports 37 flow feature columns (`src_ip`, `dst_ip`, `src_port`, `dst_port`, `protocol`, `flow_start_time`, `flow_duration`, `total_packets`, `total_bytes`, packet length stats, TCP flag counts, and IAT stats) without an `external_flow_id`.
- `detection/rules.py`, `detection/detector.py`, and `detection/alert_manager.py` are currently empty (0 bytes).
- `ml_models/predict.py` is currently empty (0 bytes), while `ml_models/saved/v2/classes_v2.json` defines 15 CIC-IDS2017 classes (`BENIGN` plus 14 attack classes).

Because upstream schemas are not yet finalized, the contracts below are **provisional and versioned under `/api/v1`**.

---

## 2. Shared Identifiers & Referential Rules

| Identifier | Type | Description |
|---|---|---|
| `external_flow_id` | `string \| null` (max 128) | Optional upstream flow identifier. Unique when provided; enables idempotent flow ingestion and detection-to-flow linking. |
| `external_event_id` | `string \| null` (max 128) | Optional upstream detection event identifier. Unique when provided; enables idempotent detection ingestion. |
| `flow_id` | `integer \| null` | Internal backend database ID for a `network_flows` row. |

**Flow Reference Rule:**
If a detection event supplies `flow_id` or `external_flow_id`, the referenced flow must already exist in `network_flows`. Otherwise the backend returns `422 Unprocessable Content`.

---

## 3. Flow Ingestion Contract (`POST /api/v1/flows`)

Accepts a JSON object with `flows: FlowRecordIn[]` (max `MAX_FLOW_BATCH_SIZE`, default `1000`).

### `FlowRecordIn`
```json
{
  "external_flow_id": "flow-20261128-0001",
  "src_ip": "192.168.1.50",
  "dst_ip": "192.168.1.10",
  "src_port": 54321,
  "dst_port": 22,
  "protocol": "TCP",
  "first_seen": "2026-11-28T18:00:00Z",
  "last_seen": "2026-11-28T18:00:12Z",
  "packet_count": 42,
  "byte_count": 5120,
  "metadata": {
    "flow_duration": 12.0,
    "syn_count": 10
  }
}
```

### Mapping Note for `preprocessing/feature_extraction.py`
When integrating `feature_extraction.py` with this endpoint:
- `first_seen` = UTC timestamp from `flow_start_time`
- `last_seen` = `flow_start_time + flow_duration`
- `packet_count` = `total_packets`
- `byte_count` = `total_bytes`
- Remaining statistical columns (e.g., `flow_bytes_per_sec`, `syn_count`, IAT stats) belong in `metadata`.

---

## 4. Rules Detection Contract (`POST /api/v1/detections/rules`)

Accepts `events: RuleDetectionIn[]` (max `MAX_DETECTION_BATCH_SIZE`, default `500`).

```json
{
  "events": [
    {
      "external_event_id": "rule-evt-001",
      "external_flow_id": "flow-20261128-0001",
      "rule_id": "RULE_SSH_BRUTE_FORCE",
      "rule_name": "SSH Brute Force Attempt",
      "attack_type": "SSH-Patator",
      "severity": "high",
      "classification_result": "rule_match",
      "is_attack": true,
      "confidence_score": 0.95,
      "detected_at": "2026-11-28T18:00:15Z",
      "description": "Multiple failed SSH connection attempts detected.",
      "recommended_action": "Investigate source IP and review SSH authentication logs.",
      "evidence": {
        "syn_count": 10,
        "window_seconds": 12
      }
    }
  ]
}
```

---

## 5. ML Detection Contract (`POST /api/v1/detections/ml`)

Accepts `events: MLDetectionIn[]` (max `MAX_DETECTION_BATCH_SIZE`, default `500`).

```json
{
  "events": [
    {
      "external_event_id": "ml-evt-001",
      "external_flow_id": "flow-20261128-0001",
      "model_name": "sgd_model_v2",
      "model_version": "v2",
      "predicted_class": "SSH-Patator",
      "attack_type": "SSH-Patator",
      "classification_result": "attack",
      "is_attack": true,
      "severity": "high",
      "confidence_score": 0.89,
      "detected_at": "2026-11-28T18:00:16Z",
      "evidence": {
        "top_features": ["dst_port", "syn_count"]
      }
    }
  ]
}
```

### ML Decision Policy (Provisional)
- The backend **does not invent ML confidence thresholds or severity mappings**.
- By default (`ML_REQUIRE_EXPLICIT_DECISION=true`), an ML event generates an alert **only** when `is_attack=true` or `classification_result` is `"attack"` / `"confirmed_attack"` (and `predicted_class` is not `"BENIGN"`).
- If `is_attack` is `null` and no explicit attack decision is provided, the event is persisted in `detection_events` with `alert_id=null` and no confirmed attack alert is generated.
- If `severity` is omitted, the resulting alert uses `severity="unknown"`.

---

## 6. Sensor Heartbeat & Live Packet Telemetry

The authenticated customer/operator endpoint `GET /api/v1/sensors` returns only sensors owned by the signed-in tenant. Newly enrolled agents post to `POST /api/v1/sensors/heartbeat` with their unique `X-TRAWIQ-SENSOR-KEY` header every two seconds. The legacy `X-TRAWIQ-INGEST-KEY` is retained only for the pre-existing tenant 1 workspace.

The heartbeat includes:
- `capture_state`: `starting`, `capturing`, or `stopped`.
- `packet_count` / `byte_count`: totals for the current sensor process session.
- `packets_per_second` / `bytes_per_second`: average rates since the previous successful heartbeat.
- `last_packet_at`: timestamp of the last packet observed.
- `recent_packets`: up to 1000 recent packet-header summaries.

Each packet summary contains timestamp, adapter, direction, source/destination IP and MAC addresses, ports when present, protocol, packet length, and decoded protocol-layer metadata. For TCP, the transport layer includes flags, sequence number, and acknowledgment number. Packet payload bytes are deliberately excluded. The Sensor Agent is a passive collector: it does not classify attacks or submit rule events. The backend analyzes the stored packet-header window and creates detection events and SOC alerts itself. The backend retains at most the latest 1000 packet headers per sensor for detection; `GET /api/v1/sensors` returns only the newest 100 of them to keep the two-second dashboard poll small. The SOC dashboard polls the sensor endpoint every two seconds and renders the feed separately from completed bidirectional flows.

Example packet entry:

```json
{
  "timestamp": "2026-11-29T18:00:00Z",
  "interface_name": "Wi-Fi",
  "direction": "OUTBOUND",
  "src_ip": "192.168.1.20",
  "dst_ip": "1.1.1.1",
  "src_port": 51515,
  "dst_port": 443,
  "src_mac": "00:11:22:33:44:55",
  "dst_mac": "aa:bb:cc:dd:ee:ff",
  "protocol": "TCP",
  "length": 74
}
```

The feed reflects only packets visible to the selected capture adapter. Selecting a Wi-Fi adapter does not guarantee visibility into other wireless clients' unicast traffic.

---


### Backend-owned TCP SYN Flood analysis

The backend evaluates TCP packet-header telemetry from the sensor's bounded
recent-packet window. The current rule requires at least 30 distinct initial
SYN attempts to one destination in a rolling one-second window, and at least
50% of mature attempts must lack a completed SYN/SYN-ACK/ACK handshake after a
250 ms grace period. A qualifying result is converted into a backend-owned
Rules Detection event and passed to the Alert Engine. The sensor never sends a
pre-classified SYN Flood event. Event IDs are deterministic per sensor,
destination, and one-second time bucket to prevent duplicate alert creation.

## 7. Customer Accounts and Sensor Enrollment

- `POST /auth/customers` — operator-only workspace provisioning. Request: `{name, slug, email, password}`; customer passwords are stored as PBKDF2 hashes.
- `POST /auth/login` — accepts `username`, `account_type` (`admin` or `user`), and `password`. Both operator and customer accounts sign in with usernames; email is used only for password recovery. The signed session includes the tenant ID and role.
- `GET /auth/me` — returns the authenticated role and tenant ID.
- `POST /api/v1/sensors/enrollment-codes` — authenticated customer/operator creates a short-lived, single-use code. Optional request: `{expires_in_minutes}` (5–60; default 15).
- `POST /api/v1/sensors/enroll` — public agent exchange. Request: `{enrollment_code, sensor_id, hostname}`; response includes a random per-device `sensor_key`. The raw code is consumed once and only a SHA-256 hash of the device key is stored server-side.
- Subsequent ingestion requests use `X-TRAWIQ-SENSOR-KEY`. The tenant is resolved from the credential record; tenant identity is never accepted from the agent payload.
- `POST /api/v1/sensors/{sensor_id}/revoke` — authenticated customer/operator revokes that sensor's credential within their own tenant.

The agent stores the returned device key in the Windows user's credential vault. Never embed enrollment codes or device credentials in the installer or source control.

## 8. Unresolved Integration Questions

1. Will `preprocessing/feature_extraction.py` (or a pipeline orchestrator) generate a deterministic `external_flow_id`?
2. Which severity scale and mapping will `detection/rules.py` and `ml_models/predict.py` emit?
3. Will `ml_models/predict.py` emit calibrated probabilities (`confidence_score`) and an explicit `is_attack` boolean, or should the backend apply a team-approved threshold?
4. Should detections referencing an unknown `external_flow_id` be rejected (`422`, current behavior) or auto-stubbed?
