# TRAWIQ Security

### Think Beyond Traffic.

**AI-Powered Network Intrusion Detection & Threat Intelligence System**

TRAWIQ Security is a network-monitoring and intrusion-detection project that combines packet capture, network-flow analysis, protocol-based detection rules, machine-learning classification, alert management, and a SOC dashboard.

> **Project status:** Academic and development prototype. Detection results are investigation indicators, not proof of compromise. The V4 ML model is experimental and should not be described as production-accurate.

## Project Links

- **Live Platform:** https://trawiq-security.vercel.app/
- **Main Repository:** https://github.com/HishamAbed/trawiq-security
- **TRAWIQ Sensor Agent:** https://github.com/HishamAbed/TRAWIQ-Sensor-Agent

## How TRAWIQ Works

1. **Network Traffic Collection** — capture traffic from a selected network interface or read packets from a PCAP file.
2. **Packet Inspection** — inspect packet headers and identify network protocols, addresses, ports, and packet characteristics.
3. **Flow Analysis** — group packets into bidirectional network flows and extract traffic statistics and features.
4. **Rule-Based Detection** — analyze TCP, UDP, ICMP/ICMPv6, ARP, and DNS behavior for suspicious patterns.
5. **Machine-Learning Classification** — use the V4 Stochastic Gradient Descent (SGD) classifier to classify supported flow-feature inputs.
6. **Backend & Database** — receive and store flow records, detection events, sensor status, and alerts through the backend API.
7. **SOC Dashboard** — present monitoring activity and security alerts for analyst review.

## Machine Learning: 15 Traffic Classes

The V4 model defines 15 output classes: one normal-traffic class and 14 attack classes.

**Normal traffic**
- `BENIGN`

**Attack classes**
- `Bot`
- `DDoS`
- `DoS GoldenEye`
- `DoS Hulk`
- `DoS Slowhttptest`
- `DoS slowloris`
- `FTP-Patator`
- `Heartbleed`
- `Infiltration`
- `PortScan`
- `SSH-Patator`
- `Web Attack - Brute Force`
- `Web Attack - SQL Injection`
- `Web Attack - XSS`

The V4 classifier uses 69 input features and incremental SGD training. Its recorded validation results include 87.71% accuracy, 87.65% weighted F1, and 26.10% macro F1. Because the dataset is imbalanced and several minority classes have weak or zero recall, accuracy alone does not represent reliable detection across all classes.

**Feature compatibility limitation:** the custom live flow extractor and the model's 69 CIC-style input features are not yet proven semantically equivalent. Matching feature count or names is not sufficient. Validate the live feature mapping against trusted reference outputs before relying on live ML predictions.

## Detection Capabilities

The rule-based detection layer includes protocol-specific analysis for:

- **TCP:** handshake/session behavior, SYN-flood indicators, and unusual TCP flag combinations.
- **UDP:** packet-rate anomalies, flood indicators, and destination-port scanning patterns.
- **ICMP / ICMPv6:** echo-request bursts, ping-sweep indicators, and Neighbor Discovery statistics.
- **ARP:** IP-to-MAC conflict indicators, ARP scans, and gratuitous ARP bursts.
- **DNS:** query-rate anomalies, NXDOMAIN bursts, and possible tunneling indicators.

Alerts are normalized and prioritized to support investigation. A rule match or ML prediction is not automatically a confirmed incident.

## TRAWIQ Sensor Agent

The **[TRAWIQ Sensor Agent](https://github.com/HishamAbed/TRAWIQ-Sensor-Agent)** is the endpoint-side companion to the main platform. It runs on a customer Windows device, discovers available network interfaces, captures traffic visible to the selected adapter, and sends sensor heartbeats and packet-header telemetry to the TRAWIQ backend.

**Integration flow:**

`Customer Device → TRAWIQ Sensor Agent → Backend API → Database → SOC Dashboard`

The Agent is maintained in a separate repository so it can be installed and updated independently. The live packet monitor reports header metadata; it does not transmit application payloads. Capture visibility depends on the selected adapter, driver support, permissions, and the traffic visible to that interface.

## Technology Stack

| Area | Technologies |
|---|---|
| Core development | Python |
| Packet capture and inspection | Scapy |
| Data processing | Pandas, NumPy |
| Machine Learning | Scikit-learn, SGD Classifier, Joblib |
| Backend API | FastAPI, Uvicorn |
| Database and migrations | PostgreSQL, SQLAlchemy, Alembic |
| SOC dashboard | HTML, CSS, JavaScript |
| Testing | Pytest, GitHub Actions |

## Repository Structure

```text
TRAWIQ-Security/
├── ai_assistant/       # Deterministic alert explanation and triage guidance
├── backend/            # FastAPI API, database models, migrations, and tests
├── capture/            # Packet capture and sample traffic utilities
├── dashboard/          # SOC dashboard interface and local development helpers
├── detection/          # Protocol analyzers and alert management
├── ml_models/          # Training, prediction, evaluation, and saved model versions
├── preprocessing/      # Dataset preparation and feature processing
├── tests/              # Main project tests
├── main.py             # Project command-line entry point
├── requirements.txt    # Root Python dependencies
└── README.md           # Main project documentation
```

## Local Development

Use a supported Python environment and install the root dependencies:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

Run the root test suite:

```powershell
python -m pytest -q tests
```

The backend has its own dependency file and tests. Configure its environment using the example file in `backend/.env.example`, keep real secrets out of Git, apply the database migrations, and start the API using the backend's FastAPI entry point. The live sensor requires a supported capture adapter, Npcap on Windows where applicable, and suitable permissions.

## Team

- **Engineer Hisham Abed** — Team Leader
- Mohamed Samir Darwish
- Hisham Abed Raafat
- Mohamed Soliman Shaaban
- Ahmed Elsayed Khalifa

## Important Notes

- TRAWIQ is an academic/development prototype, not a production-ready NIDS.
- Live capture only sees traffic available to the selected network interface.
- ML predictions and rule matches require analyst validation and supporting context.
- The offline alert explanation component is deterministic and rule-based; it is not a generative-AI chatbot.
- Never commit credentials, API keys, database URLs containing passwords, or local `.env` files.
