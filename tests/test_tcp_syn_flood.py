
import unittest
import tempfile
from pathlib import Path

from scapy.all import (
    Ether, IP, IPv6, TCP, UDP, ICMP, ARP, DNS, DNSQR, wrpcap
)
from scapy.layers.inet6 import ICMPv6EchoRequest, ICMPv6ND_NS, ICMPv6ND_NA

from detection.tcp_analyzer import detect_syn_flood, analyze_pcap


class TestTCPSynFlood(unittest.TestCase):

    def create_events(self, destination, source, completed, count=35):
        events = []
        flows = {}

        for i in range(count):
            flow_key = (
                (source, 40000 + i),
                (destination, 443),
            )

            flows[flow_key] = {
                "handshake_completed": completed
            }

            events.append({
                "timestamp": 1000 + i * 0.01,
                "source": source,
                "source_port": 40000 + i,
                "destination": destination,
                "destination_port": 443,
                "sequence": 1000 + i,
                "flow_key": flow_key,
            })

        return events, flows

    def test_detects_syn_flood(self):
        events, flows = self.create_events(
            "192.0.2.10", "10.0.0.1", False
        )

        alerts = detect_syn_flood(events, flows)

        self.assertTrue(
            any(a["type"] == "SYN_FLOOD" for a in alerts)
        )

        self.assertEqual(alerts[0]["incomplete_ratio"], 1.0)

    def test_normal_traffic_no_false_alert(self):
        events, flows = self.create_events(
            "192.0.2.20", "10.0.0.2", True
        )

        alerts = detect_syn_flood(events, flows)

        self.assertEqual(len(alerts), 0)

    def test_syn_retransmissions_counted_once(self):
        packets = []

        for i in range(5):
            packet = (
                Ether(dst="ff:ff:ff:ff:ff:ff")
                / IP(src="10.0.0.5", dst="192.0.2.30")
                / TCP(
                    sport=45000,
                    dport=443,
                    flags="S",
                    seq=123456
                )
            )

            packet.time = 3000 + i * 0.1
            packets.append(packet)

        pcap_path = None

        try:
            with tempfile.NamedTemporaryFile(
                suffix=".pcap",
                delete=False
            ) as temp_file:
                pcap_path = temp_file.name

            wrpcap(pcap_path, packets)

            results = analyze_pcap(pcap_path)

            self.assertEqual(results["total_packets"], 5)
            self.assertEqual(results["total_syn_attempts"], 1)

        finally:
            if pcap_path:
                Path(pcap_path).unlink(missing_ok=True)

    def test_syn_attempts_outside_window(self):
        events, flows = self.create_events(
            "192.0.2.40", "10.0.0.4", False, count=35
        )

        for i, event in enumerate(events):
            event["timestamp"] = 1000 + i * 0.2

        alerts = detect_syn_flood(events, flows)

        self.assertEqual(len(alerts), 0)

    def test_reused_four_tuple_new_connection(self):
        packets = []

        # First connection: completed handshake
        packets.append(
            IP(src="10.0.0.5", dst="192.0.2.50")
            / TCP(sport=45000, dport=443, flags="S", seq=100)
        )

        packets.append(
            IP(src="192.0.2.50", dst="10.0.0.5")
            / TCP(
                sport=443,
                dport=45000,
                flags="SA",
                seq=500,
                ack=101
            )
        )

        packets.append(
            IP(src="10.0.0.5", dst="192.0.2.50")
            / TCP(
                sport=45000,
                dport=443,
                flags="A",
                seq=101,
                ack=501
            )
        )

        # Second connection: same four-tuple, different sequence
        packets.append(
            IP(src="10.0.0.5", dst="192.0.2.50")
            / TCP(sport=45000, dport=443, flags="S", seq=200)
        )

        for i, packet in enumerate(packets):
            packet.time = 4000 + i

        pcap_path = None

        try:
            with tempfile.NamedTemporaryFile(
                suffix=".pcap",
                delete=False
            ) as temp_file:
                pcap_path = temp_file.name

            wrpcap(pcap_path, packets)

            results = analyze_pcap(pcap_path)

            # Current analyzer groups both connections into one flow.
            # This test documents the expected behavior for a future
            # session-aware TCP analyzer.
            self.assertEqual(
                results["total_syn_attempts"], 2
            )

            self.assertEqual(
                results["incomplete_handshakes"], 1
            )

        finally:
            if pcap_path:
                Path(pcap_path).unlink(missing_ok=True)


class ProtocolDetectionTests(unittest.TestCase):

    def write_pcap(self, packets):
        temp_file = tempfile.NamedTemporaryFile(suffix=".pcap", delete=False)
        temp_file.close()
        for packet in packets:
            if Ether in packet:
                packet[Ether].dst = "ff:ff:ff:ff:ff:ff"
        wrpcap(temp_file.name, packets)
        self.addCleanup(Path(temp_file.name).unlink, missing_ok=True)
        return temp_file.name

    @staticmethod
    def set_times(packets, start=5000.0, step=0.01):
        for index, packet in enumerate(packets):
            packet.time = start + index * step
        return packets

    def test_udp_flood_detection(self):
        from detection.udp_analyzer import analyze_pcap

        packets = [
            Ether() / IP(src="10.0.0.10", dst="192.0.2.10")
            / UDP(sport=40000, dport=9999)
            for _ in range(12)
        ]
        pcap = self.write_pcap(self.set_times(packets))
        results = analyze_pcap(pcap, flood_threshold=10,
                               distributed_flood_threshold=1000)
        self.assertEqual(results["total_packets"], 12)
        self.assertTrue(any(a["type"] == "UDP_FLOOD" for a in results["alerts"]))

    def test_udp_port_scan_detection(self):
        from detection.udp_analyzer import analyze_pcap

        packets = [
            Ether() / IP(src="10.0.0.11", dst="192.0.2.11")
            / UDP(sport=41000, dport=port)
            for port in range(10000, 10012)
        ]
        pcap = self.write_pcap(self.set_times(packets))
        results = analyze_pcap(
            pcap,
            flood_threshold=1000,
            distributed_flood_threshold=2000,
            port_scan_threshold=10,
        )
        self.assertTrue(any(a["type"] == "UDP_PORT_SCAN" for a in results["alerts"]))

    def test_icmp_echo_flood_detection(self):
        from detection.icmp_analyzer import analyze_pcap

        packets = [
            Ether() / IP(src="10.0.0.20", dst="192.0.2.20") / ICMP(type=8)
            for _ in range(12)
        ]
        pcap = self.write_pcap(self.set_times(packets))
        results = analyze_pcap(pcap, echo_flood_threshold=10)
        self.assertEqual(results["icmpv4_packets"], 12)
        self.assertTrue(any(a["type"] == "ICMP_ECHO_FLOOD" for a in results["alerts"]))

    def test_icmp_ping_sweep_detection(self):
        from detection.icmp_analyzer import analyze_pcap

        packets = [
            Ether() / IP(src="10.0.0.21", dst=f"192.0.2.{index}") / ICMP(type=8)
            for index in range(1, 13)
        ]
        pcap = self.write_pcap(self.set_times(packets))
        results = analyze_pcap(
            pcap,
            echo_flood_threshold=100,
            sweep_destination_threshold=10,
        )
        self.assertTrue(any(a["type"] == "ICMP_PING_SWEEP" for a in results["alerts"]))

    def test_icmpv6_echo_packets_are_classified(self):
        from detection.icmp_analyzer import analyze_pcap

        packets = [
            Ether() / IPv6(src="2001:db8::1", dst="2001:db8::2")
            / ICMPv6EchoRequest()
            for _ in range(3)
        ]
        pcap = self.write_pcap(self.set_times(packets))
        results = analyze_pcap(pcap)
        self.assertEqual(results["icmpv6_packets"], 3)
        self.assertEqual(results["total_packets"], 3)

    def test_arp_ip_mac_conflict_detection(self):
        from detection.arp_analyzer import analyze_pcap

        packets = [
            Ether(src="00:11:22:33:44:55") / ARP(
                op=2, hwsrc="00:11:22:33:44:55", psrc="192.0.2.30",
                hwdst="ff:ff:ff:ff:ff:ff", pdst="192.0.2.1"
            ),
            Ether(src="00:aa:bb:cc:dd:ee") / ARP(
                op=2, hwsrc="00:aa:bb:cc:dd:ee", psrc="192.0.2.30",
                hwdst="ff:ff:ff:ff:ff:ff", pdst="192.0.2.1"
            ),
        ]
        pcap = self.write_pcap(self.set_times(packets))
        results = analyze_pcap(pcap)
        self.assertEqual(results["total_packets"], 2)
        self.assertTrue(any(a["type"] == "ARP_IP_MAC_CONFLICT" for a in results["alerts"]))

    def test_arp_scan_detection(self):
        from detection.arp_analyzer import analyze_pcap

        packets = [
            Ether(src="00:11:22:33:44:55") / ARP(
                op=1, hwsrc="00:11:22:33:44:55", psrc="192.0.2.40",
                hwdst="00:00:00:00:00:00", pdst=f"192.0.2.{index}"
            )
            for index in range(1, 13)
        ]
        pcap = self.write_pcap(self.set_times(packets))
        results = analyze_pcap(pcap, scan_target_threshold=10)
        self.assertTrue(any(a["type"] == "ARP_SCAN" for a in results["alerts"]))

    def test_dns_tunneling_pattern_detection(self):
        from detection.dns_analyzer import analyze_pcap

        seeds = [
            "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMN",
            "bcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNO",
            "cdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOP",
            "defghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQ",
            "efghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQR",
            "fghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRS",
        ]
        packets = [
            Ether() / IP(src="10.0.0.50", dst="192.0.2.53")
            / UDP(sport=53000 + index, dport=53)
            / DNS(rd=1, qd=DNSQR(qname=f"{label}.example.com"))
            for index, label in enumerate(seeds)
        ]
        pcap = self.write_pcap(self.set_times(packets))
        results = analyze_pcap(pcap, tunnel_min_suspicious_queries=5)
        self.assertEqual(results["queries"], 6)
        self.assertTrue(any(
            a["type"] == "DNS_TUNNELING_SUSPECTED" for a in results["alerts"]
        ))

    def test_dns_nxdomain_burst_detection(self):
        from detection.dns_analyzer import analyze_pcap

        packets = [
            Ether() / IP(src="192.0.2.53", dst="10.0.0.51")
            / UDP(sport=53, dport=53000 + index)
            / DNS(qr=1, rcode=3, qd=DNSQR(qname=f"missing{index}.example.test"))
            for index in range(12)
        ]
        pcap = self.write_pcap(self.set_times(packets))
        results = analyze_pcap(pcap, nxdomain_threshold=10)
        self.assertEqual(results["nxdomain_responses"], 12)
        self.assertTrue(any(
            a["type"] == "DNS_NXDOMAIN_BURST" for a in results["alerts"]
        ))

    def test_alert_manager_normalizes_and_deduplicates(self):
        from detection.alert_manager import AlertManager

        manager = AlertManager(deduplication_seconds=1)
        alert = {
            "type": "SYN_FLOOD", "destination": ("192.0.2.1", 443),
            "timestamp": 10.1, "severity": "HIGH"
        }
        self.assertTrue(manager.add_alert(alert))
        self.assertFalse(manager.add_alert({**alert, "timestamp": 10.8}))
        results = manager.get_alerts()
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["protocol"], "TCP")
        self.assertEqual(results[0]["destination"], "192.0.2.1:443")

    def test_integrated_detection_engine_merges_protocol_statistics(self):
        from detection.detector import run_detection

        packets = [
            Ether() / IP(src="10.0.0.59", dst="192.0.2.59")
            / TCP(sport=45000, dport=443, flags="S", seq=100),
            Ether() / IP(src="10.0.0.60", dst="192.0.2.60")
            / UDP(sport=42000, dport=9999),
            Ether() / IP(src="10.0.0.61", dst="192.0.2.61") / ICMP(type=8),
            Ether() / IPv6(src="fe80::1", dst="ff02::1:ff00:2")
            / ICMPv6ND_NS(tgt="fe80::2"),
            Ether(src="00:11:22:33:44:55") / ARP(
                op=1, hwsrc="00:11:22:33:44:55", psrc="192.0.2.62",
                hwdst="00:00:00:00:00:00", pdst="192.0.2.1"
            ),
            Ether() / IP(src="10.0.0.63", dst="192.0.2.53")
            / UDP(sport=53000, dport=53)
            / DNS(rd=1, qd=DNSQR(qname="example.com")),
        ]
        pcap = self.write_pcap(self.set_times(packets))
        results = run_detection(pcap)
        self.assertEqual(results["packet_counts"]["TCP"], 1)
        self.assertEqual(results["packet_counts"]["UDP"], 2)
        self.assertEqual(results["packet_counts"]["ICMP"], 1)
        self.assertEqual(results["packet_counts"]["ICMPv6"], 1)
        self.assertEqual(results["packet_counts"]["ARP"], 1)
        self.assertEqual(results["protocol_results"]["dns"]["queries"], 1)
        # DNS is an application-layer subset, not counted twice.
        self.assertEqual(results["total_packets"], 6)



    def test_udp_distributed_flood_requires_multiple_sources(self):
        from detection.udp_analyzer import analyze_pcap

        packets = []
        for source_index in range(3):
            for packet_index in range(4):
                packets.append(
                    Ether() / IP(
                        src=f"10.0.1.{source_index + 1}",
                        dst="192.0.2.70"
                    ) / UDP(sport=43000 + packet_index, dport=9999)
                )
        pcap = self.write_pcap(self.set_times(packets))
        results = analyze_pcap(
            pcap,
            flood_threshold=100,
            distributed_flood_threshold=10,
        )
        self.assertTrue(any(
            alert["type"] == "UDP_DISTRIBUTED_FLOOD"
            for alert in results["alerts"]
        ))
        self.assertFalse(any(
            alert["type"] == "UDP_FLOOD"
            for alert in results["alerts"]
        ))

    def test_icmpv6_neighbor_discovery_is_counted_not_flagged(self):
        from detection.icmp_analyzer import analyze_pcap

        packets = [
            Ether() / IPv6(src="fe80::1", dst="ff02::1:ff00:2")
            / ICMPv6ND_NS(tgt="fe80::2"),
            Ether() / IPv6(src="fe80::2", dst="ff02::1")
            / ICMPv6ND_NA(tgt="fe80::2"),
        ]
        pcap = self.write_pcap(self.set_times(packets))
        results = analyze_pcap(pcap)
        self.assertEqual(results["icmpv6_packets"], 2)
        self.assertEqual(results["neighbor_discovery_counts"], {"135": 1, "136": 1})
        self.assertEqual(results["alerts"], [])

    def test_benign_mixed_traffic_does_not_trigger_alerts(self):
        from detection.detector import run_detection

        packets = [
            Ether() / IP(src="10.0.2.1", dst="192.0.2.80")
            / UDP(sport=44000 + index, dport=12345)
            for index in range(4)
        ]
        packets.extend([
            Ether() / IP(src="10.0.2.2", dst="192.0.2.81") / ICMP(type=8),
            Ether(src="00:11:22:33:44:55") / ARP(
                op=1, hwsrc="00:11:22:33:44:55", psrc="192.0.2.82",
                hwdst="00:00:00:00:00:00", pdst="192.0.2.1"
            ),
            Ether() / IP(src="10.0.2.3", dst="192.0.2.53")
            / UDP(sport=53000, dport=53)
            / DNS(rd=1, qd=DNSQR(qname="www.example.com")),
        ])
        pcap = self.write_pcap(self.set_times(packets))
        results = run_detection(pcap)
        self.assertEqual(results["alerts"], [])
        self.assertEqual(results["total_packets"], 7)



if __name__ == "__main__":
    unittest.main(verbosity=2)
