# TRAWIQ Security

### Think Beyond Traffic.

**AI-Powered Network Intrusion Detection & Threat Intelligence System**

**Team Leader:** Engineer Hisham Abed

TRAWIQ Security is a cybersecurity project designed to monitor, analyze, and detect suspicious network activities.

The project aims to help security analysts identify potential network threats, analyze network traffic, extract meaningful traffic features, and support security investigations through detection techniques, Machine Learning, and intelligent analysis.

---

## Project Objectives

- Network traffic monitoring and analysis.
- Packet capture and network protocol analysis.
- Network flow generation and feature extraction.
- Rule-based intrusion detection.
- Machine Learning-based attack classification.
- Behavioral analysis and threat correlation.
- Security alert generation and management.
- AI-assisted security investigation and reporting.
- Centralized security monitoring through a web dashboard.

---

## Technologies

- **Python** – Main programming language.
- **Scapy** – Packet capture and network analysis.
- **Pandas** – Data processing and analysis.
- **NumPy** – Numerical operations.
- **Scikit-learn** – Machine Learning.
- **Joblib** – Saving and loading trained ML models.
- **FastAPI / Backend Technologies** – Backend services (according to the backend implementation).
- **React / Frontend Technologies** – Dashboard interface (according to the frontend implementation).
- **PostgreSQL** – Database technology, subject to the final backend configuration.

---

# Project Development

## Function 1: Packet Capture & Network Analysis

**Status: Completed**

This function is responsible for capturing and analyzing network traffic.

### Implemented Features

- Reading PCAP files.
- Live network traffic capture.
- Automatic network interface discovery and selection.
- IPv4 and IPv6 packet identification.
- TCP, UDP, ICMP, ICMPv6, and ARP classification.
- Source and destination IP extraction.
- Source and destination port extraction.
- Packet size analysis.
- Protocol statistics.
- Exporting captured traffic to CSV.

### Live Capture Test

| Metric | Result |
|---|---:|
| Total Captured Packets | 1032 |
| TCP | 976 |
| UDP | 50 |
| ICMPv6 | 4 |
| ARP | 2 |

**Output Files:**
- `data/processed/live_capture.pcap`
- `data/processed/live_traffic.csv`

---

## Function 2: Data Preprocessing & Flow Feature Extraction

**Status: Core Implementation and Tests Completed**

### A. CIC-IDS2017 Dataset Processing

Implemented operations:

- Dataset inspection.
- Missing and infinite values detection and handling.
- Data cleaning and validation.
- Feature analysis and removal of constant features.
- Class distribution analysis.
- Duplicate records analysis.
- Conflicting label investigation.
- Dataset preparation and training data shuffling.
- ML-ready dataset generation.

### Dataset Processing Results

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

Eight constant features were removed during feature preparation.

Conflicting-label feature groups were investigated and excluded from the ML-ready copy, without modifying the original cleaned and prepared datasets.

### B. Live Flow Feature Extraction

Implemented features:

- Bidirectional flow identification.
- Source and destination endpoint tracking.
- Forward and backward packet classification.
- TCP connection termination using FIN and RST flags.
- Flow inactivity timeout (120 seconds).
- Packet length statistics.
- Flow duration calculation.
- Flow packet and byte counts.
- Flow bytes-per-second and packets-per-second.
- TCP flag statistics.
- Flow inter-arrival time statistics.
- CSV export.

### Live Flow Extraction Test

| Metric | Result |
|---|---:|
| Total Captured Packets | 1032 |
| Extracted IP Packets | 1030 |
| ARP Packets | 2 |
| Total Extracted Flows | 98 |
| Extracted Flow Columns | 37 |
| Forward Packets | 534 |
| Backward Packets | 496 |
| Unsupported Packets | 0 |
| Empty Flows | 0 |
| Negative Durations | 0 |
| NaN Values | 0 |
| Infinite Values | 0 |

Forward and backward packet totals were verified:

`534 + 496 = 1030`

**Output File:**

`data/processed/flows/live_capture_flows.csv`

**Technical Note:** The custom live flow extractor currently provides 37 output columns. Its feature definitions are not identical to CICFlowMeter or the original CIC-IDS2017 feature schema. The ML V4 model uses a separate 69-feature schema. Semantic compatibility between live features and the model input requires further validation before production integration.

---

## Function 3: Detection Rules & Security Research

**Status: Core Protocol Analyzers and Tests Implemented**

This function is responsible for analyzing network traffic and identifying suspicious activities using protocol-based detection rules.

The detection layer analyzes PCAP files directly and does not duplicate packet capture or bidirectional flow feature extraction.

### Implemented Detection Modules

**TCP Analysis**
- TCP session and connection analysis.
- TCP handshake validation.
- SYN flood detection indicators.
- TCP flag anomaly indicators.
- Retransmission deduplication.

**UDP Analysis**
- UDP packet-rate analysis.
- UDP flood indicators.
- Distributed destination-rate indicators.
- UDP destination-port scan indicators.

**ICMP / ICMPv6 Analysis**
- Echo-request flood indicators.
- Ping-sweep indicators.
- ICMPv6 Neighbor Discovery statistics.

**ARP Analysis**
- IP-to-MAC conflict indicators.
- ARP scanning indicators.
- Gratuitous ARP burst detection.

**DNS Analysis**
- DNS query and response statistics.
- Query-rate and NXDOMAIN burst indicators.
- Long and high-entropy query-name indicators for possible DNS tunneling.

### Alert Management

- Normalized alert structure.
- Severity classification.
- Time-bucket alert deduplication.
- Alert summaries.
- Optional JSON export.

### Integrated Detection Engine

The integrated detection engine runs protocol analyzers against a PCAP file and combines the resulting alerts.

Run the detection engine:

```powershell
python -m detection.detector --pcap data/processed/live_capture.pcap
```

Export alerts as JSON:

```powershell
python -m detection.detector --pcap data/processed/live