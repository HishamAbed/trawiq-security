"""Convert captured Scapy packets into safe, displayable header telemetry."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from scapy.data import IP_PROTOS
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import ICMPv6, IPv6
from scapy.layers.l2 import ARP, Ether


def summarize_packet(packet: Any, interface: Any) -> dict:
    """Return packet header metadata only; never copy or persist payload bytes."""
    src_ip: str | None = None
    dst_ip: str | None = None
    src_port: int | None = None
    dst_port: int | None = None
    src_mac: str | None = None
    dst_mac: str | None = None
    protocol = "OTHER"

    if packet.haslayer(Ether):
        ethernet = packet[Ether]
        src_mac = str(ethernet.src) if ethernet.src else None
        dst_mac = str(ethernet.dst) if ethernet.dst else None

    if packet.haslayer(ARP):
        arp = packet[ARP]
        src_ip = str(arp.psrc) if arp.psrc else None
        dst_ip = str(arp.pdst) if arp.pdst else None
        protocol = "ARP"
    elif packet.haslayer(IP):
        ip = packet[IP]
        src_ip, dst_ip = str(ip.src), str(ip.dst)
        if packet.haslayer(TCP):
            tcp = packet[TCP]
            src_port, dst_port = int(tcp.sport), int(tcp.dport)
            protocol = "TCP"
        elif packet.haslayer(UDP):
            udp = packet[UDP]
            src_port, dst_port = int(udp.sport), int(udp.dport)
            protocol = "UDP"
        elif packet.haslayer(ICMP):
            protocol = "ICMP"
        else:
            protocol = str(IP_PROTOS.get(int(ip.proto), f"IP/{int(ip.proto)}")).upper()
    elif packet.haslayer(IPv6):
        ip6 = packet[IPv6]
        src_ip, dst_ip = str(ip6.src), str(ip6.dst)
        if packet.haslayer(TCP):
            tcp = packet[TCP]
            src_port, dst_port = int(tcp.sport), int(tcp.dport)
            protocol = "TCP"
        elif packet.haslayer(UDP):
            udp = packet[UDP]
            src_port, dst_port = int(udp.sport), int(udp.dport)
            protocol = "UDP"
        elif packet.haslayer(ICMPv6):
            protocol = "ICMPv6"
        else:
            protocol = f"IPv6/{int(ip6.nh)}"

    interface_ip = str(getattr(interface, "ip", "") or "")
    interface_mac = str(getattr(interface, "mac", "") or "").lower()
    own_ips = {interface_ip} if interface_ip else set()
    own_macs = {interface_mac} if interface_mac else set()

    if src_ip in own_ips or (src_mac and src_mac.lower() in own_macs):
        direction = "OUTBOUND"
    elif dst_ip in own_ips or (dst_mac and dst_mac.lower() in own_macs):
        direction = "INBOUND"
    else:
        direction = "OBSERVED"

    packet_time = getattr(packet, "time", None)
    try:
        observed_at = datetime.fromtimestamp(float(packet_time), tz=timezone.utc)
    except (TypeError, ValueError, OSError):
        observed_at = datetime.now(timezone.utc)

    return {
        "timestamp": observed_at.isoformat().replace("+00:00", "Z"),
        "interface_name": str(getattr(interface, "name", "unknown") or "unknown"),
        "direction": direction,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "src_mac": src_mac,
        "dst_mac": dst_mac,
        "protocol": protocol,
        "length": int(len(packet)),
    }
