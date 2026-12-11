# TRAWIQ Security

### Think Beyond Traffic.

**AI-Powered Network Intrusion Detection & Threat Intelligence System**

**Team Leader:** Engineer Hisham Abed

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


## CS313 Artificial Intelligence — Project Discussion

This section summarizes the project in the format required for the CS313 project discussion. The complete repository remains the source of truth for implementation details.

### 1. Real-World Problem

Networks in places such as university campuses and small organizations generate large volumes of traffic. Manually inspecting every packet and connection makes it difficult for an administrator or security analyst to notice suspicious activity quickly.

TRAWIQ Security helps a network analyst monitor visible network traffic, inspect packet and flow information, identify suspicious patterns, and review possible intrusion indicators in one place.

**Intended user:** a network administrator or junior security analyst responsible for monitoring a network.

**Expected benefit:** reduce manual inspection effort and provide structured evidence and alerts for further investigation. A detection result is an indicator, not proof that a device or network has been compromised.

### 2. AI Approach and Why It Fits

TRAWIQ uses a hybrid detection pipeline:

- **Rule-based detection:** protocol-specific checks identify suspicious TCP, UDP, ICMP/ICMPv6, ARP, and DNS patterns.
- **Machine Learning classification:** the V4 model uses an incremental **Stochastic Gradient Descent (SGD) classifier** to classify network-flow feature vectors into 15 classes: BENIGN and 14 attack classes.
- **Analyst support:** alerts are normalized and presented with context. The current alert explanation module is deterministic and rule-based; it is not a generative-AI chatbot.

SGD was selected because it can be trained incrementally on shuffled chunks of a large dataset, making it practical for the CIC-IDS2017 training data used by this project. The model learns from labeled flow features and predicts a class for a supplied feature vector. Its validation results and limitations are documented in the Machine Learning section below.

**Important distinction:** the rule engine and the ML classifier are complementary components. A rule match is not an ML prediction, and an ML prediction is not automatically a confirmed attack.

### 3. Suggested Live Demo

Prepare the application and test inputs before the discussion. Demonstrate the complete workflow and show the results rather than reading source code line by line.

1. **Normal case:** use a known benign sample or normal traffic capture and show the observed traffic/flow and its BENIGN classification where the model pipeline supports it.
2. **More challenging case:** use a prepared labeled attack PCAP or dataset sample that exercises a supported detection rule or ML class. Show the evidence, resulting alert or prediction, and how an analyst reviews it.

Use test inputs that have already been verified on the presentation laptop. Do not claim that a generated or simulated sample proves a real attack occurred. Live capture depends on the selected network adapter, capture-driver availability, permissions, and traffic visible to that adapter.

### 4. Recorded ML Results and Limitations

The recorded V4 validation results are:

| Metric | Result |
|---|---:|
| Accuracy | 87.71% |
| Weighted F1 | 87.65% |
| Macro F1 | 26.10% |
| Attack Macro Recall | 27.09% |
| BENIGN False Positive Rate | 7.45% |

The dataset is imbalanced, so accuracy and weighted F1 alone do not describe performance on minority attack classes. Some minority classes have weak or zero recall. In addition, the custom live flow extractor and the CIC-style training feature pipeline are not yet proven semantically equivalent. Live predictions therefore require further validation against trusted reference captures before they can be treated as reliable.

**Current limitations:** this is an academic development prototype, not a production-ready NIDS. Alerts require analyst review; live/model feature parity and model generalization need further validation; and the current alert explanation engine is deterministic rather than generative AI.

### 5. Team

The project team:

- **Engineer Hisham Abed** — Team Leader
- Mohamed Samir Darwish
- Mohamed Soliman Shaaban
- Mohamed Elsayed Amer
- Ahmed Elsayed Khalifa

During the presentation, state each member's actual contribution in one clear line. Every registered member should be prepared to explain the whole project and answer the four individual questions, not only their own implementation area.

### 6. Four Individual Discussion Questions

Every member should rehearse concise answers to:

1. What does the project do?
2. Which AI technique did you use, and where?
3. What did you build yourself?
4. How does that technique work inside your project?

For the fourth question, be ready to explain how the SGD classifier learns from labeled flow features, how it produces a class prediction, and why the current validation metrics and live-feature limitations matter.

### 7. Discussion-Day Checklist

- The project link must be accessible to anyone who has the link and should contain the code, presentation slides, and this README.
- Rehearse a presentation of **10 minutes maximum** (approximately 6–8 slides).
- Have the project running, the laptop charged, and both demo inputs ready before your turn.
- Do not rely on installing dependencies or configuring the environment at the examiner's desk.
- Follow the CS313 Telegram group for the final discussion format, start time, exact team slot, and online/faculty location.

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

For a single-machine demo, copy `backend/.env.example` to `backend/.env`, set unique `ADMIN_PASSWORD`, `SESSION_SECRET`, and `INGEST_API_KEY` values, run migrations, and start the backend:

Open `http://127.0.0.1:8000/`. Visitors see the TRAWIQ login screen; the SOC dashboard, alert APIs, and documentation require a signed operator session. This first release uses one configured operator account (`ADMIN_USERNAME` / `ADMIN_PASSWORD`); do not share it beyond trusted operators. The legacy `dashboard/server.py` is for local-only development and must not be exposed to a network.

---

## Project Entry Point

Show available commands:

```powershell
python main.py --help
```

Run live packet capture:

```powershell
python main.py capture --live --duration 30
```

Run live flow capture and V4 prediction without backend ingestion:

```powershell
python main.py live-ml --interface "Wi-Fi"
```

Send completed live flows and V4 predictions to the local backend/dashboard:

```powershell
# Run from the repository root, with the backend already running.
$line = Get-Content .\\backend\\.env |
  Where-Object { $_ -match '^INGEST_API_KEY=' } |
  Select-Object -Last 1
if (-not $line) { throw "INGEST_API_KEY is missing from backend/.env" }
$env:TRAWIQ_INGEST_API_KEY = $line.Substring("INGEST_API_KEY=".Length)
python main.py live-ml --backend-url http://127.0.0.1:8000
```

The sensor auto-detects the computer's current default-route adapter when `--interface` is omitted. Keep this process running; the dashboard can only request an adapter change while the sensor is online. A completed flow appears after the flow manager closes it (for example, TCP termination or an idle timeout), so light traffic may leave the feed idle.

Non-BENIGN ML predictions are stored as unconfirmed telemetry by default and do not automatically create attack alerts.

Run the offline alert explainer:

```powershell
python main.py explain-alert path\to\alerts.json
```

Live packet capture on Windows requires a suitable capture driver (such as Npcap) and appropriate permissions.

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
- Function 6: backend and dashboard code are present; database setup and end-to-end integration tests remain required.
- The repository is a development prototype, not a production-ready NIDS.


### Local end-to-end startup (Windows PowerShell)

Terminal 1 — backend:

```powershell
cd backend
Copy-Item .env.example .env
# Generate three different random values, then paste them into backend/.env:
python -c "import secrets; print('ADMIN_PASSWORD='+secrets.token_urlsafe(24)); print('SESSION_SECRET='+secrets.token_urlsafe(48)); print('INGEST_API_KEY='+secrets.token_urlsafe(48))"
python -m pip install -r requirements.txt
alembic upgrade head
uvicorn main:app --host 127.0.0.1 --port 8000
```

Open `http://127.0.0.1:8000/` in your browser and sign in. Terminal 2 — set the sensor key and start live Wi-Fi capture and backend ingestion:

```powershell
python main.py live-ml --interface "Wi-Fi" --backend-url http://127.0.0.1:8000
```

Use an Administrator PowerShell if Npcap permissions require it. The dashboard server is local-development only and binds to loopback.
