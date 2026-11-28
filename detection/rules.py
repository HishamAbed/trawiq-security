"""Detection rule thresholds and metadata for TRAWIQ Security.

Thresholds are intentionally configurable by analyzer function arguments so
unit tests and later deployments can tune them to the monitored network.
"""

# TCP
TCP_SYN_WINDOW_SECONDS = 1.0
TCP_SYN_THRESHOLD = 30
TCP_INCOMPLETE_RATIO_THRESHOLD = 0.50

# UDP
UDP_FLOOD_WINDOW_SECONDS = 1.0
UDP_FLOOD_PACKET_THRESHOLD = 100
UDP_DISTRIBUTED_FLOOD_PACKET_THRESHOLD = 250
UDP_PORT_SCAN_WINDOW_SECONDS = 10.0
UDP_PORT_SCAN_PORT_THRESHOLD = 20

# ICMP / ICMPv6
ICMP_ECHO_WINDOW_SECONDS = 1.0
ICMP_ECHO_FLOOD_THRESHOLD = 50
ICMP_SWEEP_WINDOW_SECONDS = 10.0
ICMP_SWEEP_DESTINATION_THRESHOLD = 20

# ARP
ARP_SCAN_WINDOW_SECONDS = 10.0
ARP_SCAN_TARGET_THRESHOLD = 20
ARP_GRATUITOUS_WINDOW_SECONDS = 10.0
ARP_GRATUITOUS_THRESHOLD = 10

# DNS
DNS_QUERY_WINDOW_SECONDS = 10.0
DNS_QUERY_BURST_THRESHOLD = 100
DNS_NXDOMAIN_WINDOW_SECONDS = 10.0
DNS_NXDOMAIN_THRESHOLD = 20
DNS_TUNNEL_WINDOW_SECONDS = 60.0
DNS_TUNNEL_MIN_SUSPICIOUS_QUERIES = 5
DNS_TUNNEL_LABEL_MIN_LENGTH = 40
DNS_TUNNEL_ENTROPY_THRESHOLD = 3.5
DNS_LONG_NAME_LENGTH = 180

RULE_DESCRIPTIONS = {
    "TCP_SYN_FLOOD": "High rate of TCP SYN attempts with a high incomplete-handshake ratio.",
    "TCP_NULL_SCAN": "TCP packets with no flags were observed.",
    "TCP_SYN_FIN": "TCP packets with both SYN and FIN flags were observed.",
    "TCP_SYN_RST": "TCP packets with both SYN and RST flags were observed.",
    "TCP_FIN_RST": "TCP packets with both FIN and RST flags were observed.",
    "TCP_XMAS_SCAN": "TCP packets with the XMAS flag combination were observed.",
    "SYN_FLOOD": "High rate of TCP SYN attempts with a high incomplete-handshake ratio.",
    "UDP_FLOOD": "High UDP packet rate from one source to one destination.",
    "UDP_DISTRIBUTED_FLOOD": "High aggregate UDP packet rate targeting one destination.",
    "UDP_PORT_SCAN": "One source contacted many UDP destination ports on one host.",
    "ICMP_ECHO_FLOOD": "High rate of ICMP or ICMPv6 echo requests to one destination.",
    "ICMP_PING_SWEEP": "One source sent echo requests to many destination hosts.",
    "ARP_IP_MAC_CONFLICT": "One IPv4 address was advertised by multiple MAC addresses.",
    "ARP_SCAN": "One MAC address queried many IPv4 destinations in a short period.",
    "ARP_GRATUITOUS_BURST": "Unusually high rate of gratuitous ARP announcements.",
    "DNS_QUERY_BURST": "A client generated an unusually high DNS query rate.",
    "DNS_NXDOMAIN_BURST": "A client received an unusually high number of NXDOMAIN responses.",
    "DNS_LONG_QUERY_NAME": "A DNS query name is unusually long and should be reviewed.",
    "DNS_TUNNELING_SUSPECTED": "Repeated long, high-entropy DNS labels may indicate DNS tunneling.",
}
