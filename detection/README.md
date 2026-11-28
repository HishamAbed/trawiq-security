# TRAWIQ Security — Member 3 Detection Layer

The detection layer reads PCAP files directly. It does not repeat packet capture or bidirectional flow feature extraction implemented in `capture/` and `preprocessing/`.

## Run all analyzers together

From the repository root:

```powershell
python -m detection.detector --pcap data/processed/live_capture.pcap
```

Export normalized alerts to JSON:

```powershell
python -m detection.detector --pcap data/processed/live_capture.pcap --alerts-json data/processed/detection_alerts.json
```

## Modules

| Module | Responsibility |
|---|---|
| `tcp_analyzer.py` | TCP flow/session analysis, handshake tracking, SYN flood and flag anomalies |
| `udp_analyzer.py` | UDP rate, flood, distributed-rate and destination-port-scan indicators |
| `icmp_analyzer.py` | ICMPv4/ICMPv6 echo flood, ping sweep and Neighbor Discovery statistics |
| `arp_analyzer.py` | IP/MAC conflicts, ARP scans and gratuitous ARP bursts |
| `dns_analyzer.py` | DNS query/response counts, bursts, NXDOMAIN and possible tunneling indicators |
| `rules.py` | Centralized detection thresholds and rule descriptions |
| `alert_manager.py` | Alert normalization, de-duplication, severity summary and JSON output |
| `detector.py` | Integrated PCAP analysis and combined report |

## Tests

```powershell
python -m unittest tests.test_tcp_syn_flood -v
```

The test file includes the existing TCP SYN-flood cases plus protocol analyzer and integration tests.

## Important interpretation notes

- A detection alert is a signal for investigation, not proof of malicious activity.
- DNS is an application-layer protocol carried over UDP or TCP. DNS packet counts are reported separately but are not added to the network packet total a second time.
- ARP IP/MAC conflicts can also occur in legitimate failover or virtual-IP environments; validate the observed MAC addresses against the network design.
- High-entropy DNS labels and long query names are heuristics. Confirm them with endpoint, resolver, and traffic context before classifying DNS tunneling.
- Tune thresholds in `rules.py` for the expected traffic volume and network topology.
- Validate against benign, attack-generated, and production-like PCAPs before deployment.
