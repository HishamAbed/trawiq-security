# TRAWIQ Security

### Think Beyond Traffic.

**AI-Powered Network Intrusion Detection & Threat Intelligence System**

**Team Leader:** Engineer Hisham Abed

TRAWIQ Security is a cybersecurity project designed to monitor, analyze, and detect suspicious network activities. It combines packet capture, network-flow processing, protocol-based detection, machine-learning classification, alert management, and analyst-facing tools.

---

## Project Objectives

- Monitor and analyze network traffic.
- Capture packets and inspect network protocols.
- Generate bidirectional network flows and extract traffic features.
- Detect suspicious behavior using protocol-based rules.
- Classify network flows using Machine Learning.
- Normalize, correlate, and manage security alerts.
- Explain alert evidence and recommend defensive investigation steps.
- Present alert statistics and investigation queues through a web dashboard.

---

## Technologies

- **Python** — packet processing, detection, ML, and backend services.
- **Scapy** — packet capture and protocol analysis.
- **Pandas / NumPy** — data processing and numerical operations.
- **Scikit-learn / Joblib** — model training, evaluation, and inference.
- **FastAPI / SQLAlchemy / Alembic** — backend API and database layer.
- **PostgreSQL** — persistent backend database (configured through the backend environment).
- **JavaScript / Vite** — web dashboard development.

---

# Project Development

## Function 1: Packet Capture & Network Analysis

**Status: Implemented**

- PCAP file reading and live network capture.
- Network interface discovery and selection.
- IPv4 and IPv6 packet identification.
- TCP, UDP, ICMP, ICMPv6, and ARP classification.
- Source/destination IP and port extraction.
- Packet-size and protocol statistics.
- CSV export.

A documented live-capture run processed 1,032 packets: 976 TCP, 50 UDP, 4 ICMPv6, and 2 ARP packets.

Example:

```powershell
python .\capture\packet_capture.py --live --duration 30
```

---

## Function 2: Data Preprocessing & Flow Feature Extraction

**Status: Core implementation completed; live-to-model feature parity still requires validation**

### CIC-IDS2017 processing

- Dataset inspection, cleaning, and validation.
- Missing/infinite value checks.
- Constant-feature and class-balance analysis.
- Duplicate and conflicting-label investigation.
- ML-ready dataset preparation and training-data shuffling.

Recorded dataset summary: 8 source files, 2,830,743 original rows, 79 original columns, 15 classes, and 2,258,978 shuffled training rows. Eight constant features were removed during preparation.

### Live flow extraction

- Bidirectional TCP/UDP flow identification.
- Forward/backward packet classification.
- TCP FIN/RST termination and inactivity timeouts.
- Packet, byte, duration, rate, TCP-flag, and inter-arrival statistics.
- CSV output.

A documented test processed 1,030 IP packets into 98 flows, with 37 output columns and no NaN or infinite values.

**Integration limitation:** the existing preprocessing flow extractor produces 37 columns, while ML V4 expects 69 features. The separate live V4 extractor produces 69 named values, but exact semantic parity with the CICFlowMeter training features has not yet been established. Do not treat live predictions as production-validated until reference-PCAP parity tests are completed.

---

## Function 3: Detection Rules & Security Research

**Status: Protocol analyzers and integrated PCAP detection implemented**

The detection layer analyzes PCAP files and combines protocol-specific results.

- **TCP:** handshake and session indicators, SYN flood, and suspicious flag combinations.
- **UDP:** packet-rate/flood indicators, distributed destination-rate indicators, and destination-port scan indicators.
- **ICMP / ICMPv6:** echo flood, ping sweep, and Neighbor Discovery statistics.
- **ARP:** IP-to-MAC conflict, scanning, and gratuitous ARP burst indicators.
- **DNS:** query/response statistics, query bursts, NXDOMAIN bursts, long-name and possible tunneling indicators.
- **Alert Manager:** normalized alerts, severity, deduplication, summaries, and JSON export.

Run:

```powershell
python -m detection.detector --pcap data/processed/live_capture.pcap
```

Optional JSON export:

```powershell
python -m detection.detector --pcap data/processed/live_capture.pcap --alerts-json output/alerts.json
```

---

## Function 4: Machine Learning

**Status: V2, V3, and V4 pipelines/artifacts are present; V4 is the selected project model**

The V4 predictor loads its model, scaler, class list, and dedicated `feature_schema_v4.json` once, validates feature names/order and model classes, rejects missing or non-finite input values, and returns the predicted class with available confidence/decision information. The legacy V2 schema remains separate.

V4 training uses chunked incremental SGD and selects candidates using validation Macro F1. The final test split is not used for training or candidate selection.

### V4 validation snapshot

| Metric | Result |
|---|---:|
| Validation rows | 338,847 |
| Features | 69 |
| Classes | 15 |
| Validation Macro F1 | 26.10% |
| Accuracy | 87.71% |
| Weighted F1 | 87.65% |
| Attack Macro Recall | 27.09% |
| BENIGN False Positive Rate | 7.45% |

**Model limitation:** the dataset is highly imbalanced. Accuracy is not sufficient to describe attack-class performance; several minority classes still need improvement. These are validation metrics, not final test-set results or a guarantee of real-world detection performance.

Check predictor readiness:

```powershell
python -m ml_models.predict_v4
```

---

## Function 5: AI-Assisted Alert Explanation

**Status: Initial offline explanation module implemented**

The current assistant milestone is deterministic and offline; it is not represented as a connected generative LLM.

- Explains known protocol-rule alerts and selected ML labels.
- Returns alert context, evidence, and recommended defensive checks.
- Provides a safe fallback for unknown alert types.
- States limitations and does not treat an ML prediction as a confirmed incident.
- Does not send network telemetry to an external service.

Run the demonstration:

```powershell
python -m ai_assistant.explain_alert
```

---

## Function 6: Web Dashboard

**Status: Initial API-connected dashboard implemented; runtime integration/deployment verification pending**

The Vite dashboard reads real data from the FastAPI backend; it does not use mock alert records.

- Backend health/connection status.
- Total, new, and last-24-hour alert counters.
- Severity and alert-status distributions.
- Recent alert table with severity/status filters.
- Alert status updates through the backend API.

See [dashboard/README.md](dashboard/README.md) for setup and run instructions.

---

## Backend & Alert Engine

The backend implementation is under `backend/` and includes FastAPI routes, alert processing, SQLAlchemy models, Alembic migrations, and API tests. Its setup and API contracts are documented in [backend/README.md](backend/README.md) and [backend/docs/API_CONTRACTS.md](backend/docs/API_CONTRACTS.md).

The backend and dashboard must be configured and run together for end-to-end dashboard operation.

---

## Testing

Run the Python test suite from the repository root:

```powershell
python -m pytest -q
```

The previously recorded project test run reported **24 passed** with Scapy deprecation warnings. New AI-assistant tests have been added on the integration branch and must be run together with the existing suite before this branch is considered fully verified.

Run the AI-assistant tests independently:

```powershell
python -m unittest discover -s tests -p "test_ai_assistant.py" -v
```

Build the dashboard:

```powershell
cd dashboard
npm install
npm run build
```

---

## Repository Structure

```text
TRAWIQ-Security/
├── ai_assistant/
├── backend/
├── capture/
├── dashboard/
│   ├── src/
│   ├── index.html
│   └── package.json
├── data/
│   ├── raw/
│   └── processed/
├── detection/
├── ml_models/
│   └── saved/
├── preprocessing/
├── tests/
├── main.py
├── requirements.txt
└── README.md
```

Large datasets, local environments, generated output, and secrets are intentionally excluded from Git by `.gitignore`. Obtain the CIC-IDS2017 dataset separately and configure local environment variables as documented by each component.

---

## Current Project Readiness

The repository contains implementations for packet capture, preprocessing, protocol detection, ML prediction, an offline alert-explanation module, and an initial dashboard.

**Remaining integration work:**
1. Validate live 69-feature calculations against a trusted CICFlowMeter/reference-PCAP output.
2. Connect the live capture/flow pipeline to backend ingestion and verify stable flow/event identifiers.
3. Run backend tests and verify database migrations against the intended PostgreSQL version.
4. Run the dashboard against a live backend and verify alert listing/status updates.
5. Add representative benign and attack PCAP integration tests.
6. Evaluate ML V4 on an untouched final test split and improve minority-class recall.
7. Decide whether a future generative assistant is required and, if so, define provider, privacy, and credentials policies first.

The project should not be described as production-ready until these end-to-end checks pass.
