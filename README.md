# TRAWIQ Security

### Think Beyond Traffic.

**AI-Powered Network Intrusion Detection & Threat Intelligence System**

**Team Leader:** Engineer Hisham Abed

**Project Links**

- **Live Project:** https://trawiq-security.vercel.app/
- **Main Project Repository:** https://github.com/HishamAbed/trawiq-security
- **TRAWIQ Sensor Agent Repository:** https://github.com/HishamAbed/TRAWIQ-Sensor-Agent

TRAWIQ Security is a cybersecurity project designed to monitor, analyze, and detect suspicious network activities. It combines packet capture, flow analysis, protocol-based detection, Machine Learning classification, alert management, and a local SOC dashboard.

The project is an academic and development prototype. Detection results are indicators for analyst investigation, not automatic proof of compromise.

---

## Project Objectives

- Network traffic monitoring and analysis.
- Packet capture and network protocol analysis.
- Network flow generation and feature extraction.
- Rule-based intrusion detection.
- Machine Learning-based attack classification.
- Security alert generation and management.
- Analyst-oriented alert explanation and triage guidance.
- Centralized security monitoring through a web dashboard.


## Project Overview

### The Problem

Networks in places such as university campuses and small organizations generate large volumes of traffic. Manually inspecting every packet and connection makes it difficult for administrators and security analysts to identify suspicious activity efficiently.

TRAWIQ Security helps analysts monitor visible network traffic, inspect packet and flow information, identify suspicious patterns, and review possible intrusion indicators through a centralized security dashboard.

**Intended users:** network administrators and security analysts.

**Project goal:** reduce manual inspection effort and provide structured evidence for investigation. A detection result is an indicator that requires analyst review, not proof of compromise.

### AI and Detection Approach

TRAWIQ uses a hybrid detection pipeline:

- **Rule-based detection:** protocol-specific checks identify suspicious TCP, UDP, ICMP/ICMPv6, ARP, and DNS patterns.
- **Machine Learning:** the V4 model uses an incremental **Stochastic Gradient Descent (SGD) classifier** to classify network-flow feature vectors into 15 classes: BENIGN and 14 attack classes.
- **Analyst support:** alerts are normalized and presented with context. The current alert explanation module is deterministic and rule-based; it is not a generative-AI chatbot.

SGD supports incremental training on shuffled chunks of the CIC-IDS2017 dataset. The model learns from labeled flow features and predicts a class for a supplied feature vector. Rule matches and ML predictions are separate signals; neither is automatically a confirmed attack.

### Demonstration Scenarios

The hosted dashboard can be used to review monitored traffic, detections, alerts, and sensor activity. For a project demonstration, prepare two verified examples:

1. **Normal traffic:** show a benign sample or normal capture and its observed traffic/flow information.
2. **Suspicious traffic:** show a prepared attack PCAP or dataset sample that exercises a supported rule or ML class, then explain the evidence and analyst review.

Live capture depends on the selected network adapter, capture-driver availability, permissions, and traffic visible to that adapter. Use verified test inputs and do not present simulated traffic as proof of a real-world attack.

### Team

- **Engineer Hisham Abed** — Team Leader
- Mohamed Samir Darwish
- Mohamed Soliman Shaaban
- Mohamed Elsayed Amer
- Ahmed Elsayed Khalifa

---

## Technologies

- **Python** – Main programming language.
- **Scapy** – Packet capture and network analysis.
- **Pandas / NumPy** – Data processing and numerical operations.
- **Scikit-learn / Joblib** – Machine Learning and model persistence.
- **FastAPI / Uvicorn** – Backend REST API.
- **SQLAlchemy / Alembic / PostgreSQL** – Persistence and database migrations.
- **HTML / CSS / JavaScript** – Lightweight dashboard interface.
- **Pytest** – Automated tests.

---

# Project Development

## Function 1: Packet Capture & Network Analysis

**Status: Implemented**

- Read PCAP files and capture live network traffic.
- Discover and select available network interfaces.
- Identify IPv4 and IPv6 packets.
- Classify TCP, UDP, ICMP, ICMPv6, and ARP.
- Extract source/destination IP addresses and ports.
- Collect packet-size and protocol statistics.
- Export captured traffic to CSV and PCAP.

### Recorded Live Capture Test

| Metric | Result |
|---|---:|
| Total Captured Packets | 1,032 |
| TCP | 976 |
| UDP | 50 |
| ICMPv6 | 4 |
| ARP | 2 |

Recorded output paths:
- `data/processed/live_capture.pcap`
- `data/processed/live_traffic.csv`

These are recorded test outputs; the data directory is not committed to Git.

---

## Function 2: Data Preprocessing & Flow Feature Extraction

**Status: Core implementation completed; live/model semantic parity requires validation**

### A. CIC-IDS2017 Dataset Processing

Implemented operations:
- Dataset inspection and validation.
- Missing and infinite value handling.
- Data cleaning and feature analysis.
- Removal of constant features.
- Class distribution and duplicate analysis.
- Conflicting-label investigation.
- Dataset preparation, shuffling, and ML-ready dataset generation.

### Recorded Dataset Processing Results

| Metric | Result |
|---|---:|
| Original Dataset Files | 8 |
| Original Rows | 2,830,743 |
| Original Columns | 79 |
| Prepared Features | 70 |
| Prepared Columns Including Label | 71 |
| Classes | 15 |
| Rows in ML Dataset Copy | 2,823,723 |
| Training Rows Shuffled | 2,258,978 |

Eight constant features were removed during feature preparation. Conflicting-label feature groups were investigated and excluded from the ML-ready copy without modifying the original cleaned and prepared datasets.

### B. Custom Live Flow Extraction

Implemented features:
- Bidirectional TCP/UDP flow identification.
- Source and destination endpoint tracking.
- Forward and backward packet classification.
- TCP FIN/RST termination and idle timeouts.
- Packet/byte counts, duration, rates, and packet-length statistics.
- TCP flag and inter-arrival-time statistics.
- CSV export.

### Recorded Live Flow Test

| Metric | Result |
|---|---:|
| Captured Packets | 1,032 |
| Extracted IP Packets | 1,030 |
| ARP Packets | 2 |
| Extracted Flows | 98 |
| Flow CSV Columns | 37 |
| Forward Packets | 534 |
| Backward Packets | 496 |
| Unsupported Packets | 0 |
| Empty Flows | 0 |
| Negative Durations | 0 |
| NaN / Infinite Values | 0 |

Forward and backward packet totals: `534 + 496 = 1,030`.

**Important compatibility note:** the custom preprocessing flow extractor produces 37 columns, while the V4 classifier expects 69 CIC-style features. A separate live feature extractor creates 69 named values, but matching the feature count and order does not prove semantic equivalence to the training pipeline. Validate live features against trusted reference PCAP/CICFlowMeter outputs before treating live predictions as reliable.

---

## Function 3: Detection Rules & Security Research

**Status: Protocol analyzers and integrated PCAP engine implemented**

The detection layer analyzes PCAP files directly and does not duplicate packet capture or flow extraction.

### Implemented Protocol Analyzers

**TCP**
- Session and handshake tracking.
- SYN flood indicators.
- TCP flag anomaly indicators (NULL, SYN/FIN, SYN/RST, FIN/RST, XMAS).
- Retransmission-aware SYN attempt handling.

**UDP**
- UDP packet-rate flood indicators.
- Distributed destination-rate indicators.
- UDP destination-port scan indicators.

**ICMP / ICMPv6**
- Echo-request flood indicators.
- Ping-sweep indicators.
- ICMPv6 Neighbor Discovery statistics.

**ARP**
- IP-to-MAC conflict indicators.
- ARP scan indicators.
- Gratuitous ARP burst indicators.

**DNS**
- Query and response statistics.
- Query-rate and NXDOMAIN burst indicators.
- Long/high-entropy query-name indicators for possible DNS tunneling.

### Alert Management

- Normalized alert schema and endpoint formatting.
- Severity classification.
- Time-bucket deduplication.
- Alert summaries and JSON export.

Run integrated PCAP detection:

```powershell
python main.py detect --pcap data/processed/live_capture.pcap
```

Export alerts:

```powershell
python main.py detect --pcap data/processed/live_capture.pcap --alerts-json data/processed/alerts.json
```

---

## Function 4: Machine Learning-Based Intrusion Detection

**Status: V2, V3, and V4 pipelines implemented; V4 predictor load check passed**

The current development branch preserves the team's V4 artifacts and predictor. The older V3 files remain in the repository as historical model versions; V4 is the selected current model.

### V4 Model

- 69 input features.
- 15 output classes (BENIGN plus 14 attack classes).
- Incremental SGD training using shuffled chunks.
- Candidate selection based on validation Macro F1.
- Scaler, class list, model, validation report, and confusion matrix saved under `ml_models/saved/v4/`.
- Predictor validates required features, numeric values, feature count/order, and model classes.

### Recorded V4 Validation Results

| Metric | Result |
|---|---:|
| Training Rows | 1,920,131 |
| Validation Rows | 338,847 |
| Total Rows | 2,258,978 |
| Accuracy | 87.71% |
| Weighted F1 | 87.65% |
| Macro F1 | 26.10% |
| Attack Macro Recall | 27.09% |
| BENIGN False Positive Rate | 7.45% |

The final test split was not used for training or candidate selection. Accuracy and weighted F1 are affected by class imbalance; several minority classes still have weak or zero recall. V4 is experimental and must not be described as production-accurate.

Check the saved V4 model:

```powershell
python main.py check-ml
```

---

## Function 5: AI Assistant & Alert Explanation

**Status: Initial offline explanation engine implemented; generative AI integration not implemented**

The `ai_assistant/explain_alert.py` module provides deterministic, rule-based analyst guidance:
- Explain known detection rule identifiers.
- Describe why an alert may matter.
- Suggest investigation and triage actions.
- Preserve alert source, destination, timestamp, and evidence.
- Provide a safe generic fallback for unknown alert types.

It explicitly does not confirm that an attack occurred and does not call an external LLM. This is a transparent baseline for future AI-assisted investigation.

Run it against an alert JSON file:

```powershell
python main.py explain-alert data/processed/alerts.json --output data/processed/alert_explanations.json
```

---

## Function 6: Backend API & SOC Dashboard

**Status: Backend ingestion and dashboard activity feed integrated; full deployment validation remains environment-dependent**

### Backend

The `backend/` folder contains:
- FastAPI application and health/readiness endpoints.
- Flow and rule/ML detection ingestion routes.
- Alert listing, filtering, details, and status updates.
- Alert correlation and dashboard statistics services.
- SQLAlchemy models and Alembic migrations.
- Backend tests and API contract documentation.

See [Backend README](backend/README.md) for database configuration, migrations, API startup, and backend tests. Deployment and sensor connection details should match the currently configured hosting environment; do not use the legacy Render deployment guide as the source of truth.

### Dashboard

The `dashboard/` folder contains the dependency-free SOC dashboard served by the FastAPI backend:
- Overview, alert queue, detections, completed network flows, threat hunt, and analyst actions.
- Live Packets monitor showing actual Scapy-captured packet headers from the selected sensor, with session totals, packets/second, bytes/second, last packet time, source/destination, protocol and size.
- Search and protocol filters for the rolling packet feed; sensor metrics and packet headers refresh every two seconds.
- Sensor interface selection with automatic request submission; the running sensor applies the change on its next heartbeat.
- Alert inspection, filtering, status updates, and manual/automatic refresh.

The packet monitor is separate from the completed-flow table: packets are reported as soon as they are observed, while a bidirectional flow appears after the flow manager closes it. The packet feed sends header metadata only; packet payloads are not sent or stored. It can show only traffic visible to the selected adapter.

The hosted application is available at **https://trawiq-security.vercel.app/**. The frontend is hosted on Vercel, with the backend and database configured separately. The dashboard requires an authenticated account. The legacy `dashboard/server.py` is for local development only and is not the hosted application.

### TRAWIQ Sensor Agent

The **[TRAWIQ Sensor Agent](https://github.com/HishamAbed/TRAWIQ-Sensor-Agent)** is the endpoint-side companion application for TRAWIQ Security. It runs on a customer's Windows machine and collects network telemetry from a selected physical or virtual network adapter.

Its responsibilities include:
- Discovering available network interfaces and capturing live Ethernet, IPv4/IPv6, ARP, TCP, UDP, and ICMP traffic.
- Decoding packet layers and tracking bidirectional network flows.
- Monitoring traffic and identifying basic suspicious patterns locally.
- Sending sensor heartbeats, traffic statistics, and decoded packet-header metadata to the TRAWIQ Security backend over HTTPS. Raw application payloads are not transmitted.

### How the Agent Connects to the Platform

1. The customer signs in to the hosted **[TRAWIQ Security Dashboard](https://trawiq-security.vercel.app/)**.
2. The customer installs and launches the Sensor Agent on the Windows device.
3. On first launch, the Agent opens the TRAWIQ dashboard in the browser and requests account-assisted device pairing.
4. After the signed-in customer authorizes the pairing, the backend issues a unique credential for that sensor. The Agent stores it in the Windows user credential vault.
5. The Agent sends periodic heartbeats and packet-header telemetry to the backend. The dashboard uses this data to show sensor status, live packet activity, and related monitoring information.

**Architecture:** Customer device / Sensor Agent → TRAWIQ Security Backend API → Database and SOC Dashboard.

The Agent is maintained in a separate repository so it can be installed and updated independently from the main platform. Both repositories are parts of the same TRAWIQ Security project. Full end-to-end behavior depends on the deployed backend configuration, database migrations, and successful device enrollment.

---

## Tests & Validation

Run the repository test suite:

```powershell
python -m pytest -q
```

GitHub Actions runs the root suite in `tests/` and the backend suite in `backend/tests/` on pushes and pull requests to `main`. To reproduce both locally:

```powershell
python -m pip install -r requirements.txt
python -m pytest -q tests

cd backend
python -m pip install -r requirements.txt
python -m pytest -q
```

The backend tests use an isolated in-memory SQLite database unless an optional `TEST_DATABASE_URL` is configured.

---

## Repository Structure

```text
TRAWIQ-Security/
├── ai_assistant/
│   └── explain_alert.py
├── backend/
│   ├── app/
│   ├── alembic/
│   ├── docs/
│   └── tests/
├── capture/
│   ├── packet_capture.py
│   └── generate_sample.py
├── dashboard/
│   ├── index.html
│   ├── server.py
│   └── README.md
├── detection/
│   ├── protocol analyzers
│   ├── alert_manager.py
│   ├── detector.py
│   └── live capture and flow modules
├── ml_models/
│   ├── saved/
│   │   ├── v2/
│   │   ├── v3/
│   │   └── v4/
│   ├── predict_v4.py
│   └── train_v4.py
├── preprocessing/
├── tests/
├── main.py
├── requirements.txt
└── README.md
```

## Current Project Readiness

- Functions 1–4: core implementations are present; live/model semantic parity and final model generalization still require validation.
- Function 5: offline alert explanation is implemented; generative AI integration remains future work.
- Function 6: the hosted dashboard and backend integration are available; full end-to-end behavior should still be validated against the deployed environment.
- The repository is a development prototype, not a production-ready NIDS.
