"""Convert captured Scapy packets into safe, displayable header telemetry."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from scapy.data import IP_PROTOS
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6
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
        elif int(ip6.nh) == 58:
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

    # Keep protocol headers as structured, JSON-safe values for Wireshark-style
    # inspection. Application payload bytes are intentionally never included.
    layers: dict[str, dict[str, Any]] = {
        "frame": {
            "captured_length": int(len(packet)),
            "layer_count": len(packet.layers()),
        }
    }
    if packet.haslayer(Ether):
        ethernet = packet[Ether]
        layers["ethernet"] = {
            "source_mac": str(ethernet.src),
            "destination_mac": str(ethernet.dst),
            "ether_type": int(ethernet.type),
        }
    if packet.haslayer(IP):
        ip = packet[IP]
        layers["network"] = {
            "name": "IPv4",
            "version": int(ip.version),
            "header_length": int(ip.ihl or 0) * 4,
            "dscp": int(ip.tos) >> 2,
            "ecn": int(ip.tos) & 0x03,
            "total_length": int(ip.len or 0),
            "identification": int(ip.id),
            "flags": str(ip.flags),
            "fragment_offset": int(ip.frag),
            "ttl": int(ip.ttl),
            "protocol_number": int(ip.proto),
            "header_checksum": int(ip.chksum or 0),
            "source_ip": str(ip.src),
            "destination_ip": str(ip.dst),
        }
    elif packet.haslayer(IPv6):
        ip6 = packet[IPv6]
        layers["network"] = {
            "name": "IPv6",
            "version": int(ip6.version),
            "traffic_class": int(ip6.tc),
            "flow_label": int(ip6.fl),
            "payload_length": int(ip6.plen or 0),
            "next_header": int(ip6.nh),
            "hop_limit": int(ip6.hlim),
            "source_ip": str(ip6.src),
            "destination_ip": str(ip6.dst),
        }
    elif packet.haslayer(ARP):
        arp = packet[ARP]
        layers["network"] = {
            "name": "ARP",
            "hardware_type": int(arp.hwtype),
            "protocol_type": int(arp.ptype),
            "hardware_size": int(arp.hwlen or 0),
            "protocol_size": int(arp.plen or 0),
            "operation": int(arp.op),
            "sender_mac": str(arp.hwsrc),
            "sender_ip": str(arp.psrc),
            "target_mac": str(arp.hwdst),
            "target_ip": str(arp.pdst),
        }
    if packet.haslayer(TCP):
        tcp = packet[TCP]
        layers["transport"] = {
            "name": "TCP",
            "source_port": int(tcp.sport),
            "destination_port": int(tcp.dport),
            "sequence_number": int(tcp.seq),
            "acknowledgment_number": int(tcp.ack),
            "data_offset": int(tcp.dataofs or 0),
            "reserved": int(tcp.reserved),
            "flags": str(tcp.flags),
            "window_size": int(tcp.window),
            "checksum": int(tcp.chksum or 0),
            "urgent_pointer": int(tcp.urgptr),
            "options": [str(option) for option in (tcp.options or [])],
        }
    elif packet.haslayer(UDP):
        udp = packet[UDP]
        layers["transport"] = {
            "name": "UDP",
            "source_port": int(udp.sport),
            "destination_port": int(udp.dport),
            "length": int(udp.len or 0),
            "checksum": int(udp.chksum or 0),
        }
    elif packet.haslayer(ICMP):
        icmp = packet[ICMP]
        layers["transport"] = {
            "name": "ICMP",
            "type": int(icmp.type),
            "code": int(icmp.code),
            "checksum": int(icmp.chksum or 0),
            "identifier": int(icmp.id),
            "sequence": int(icmp.seq),
        }
    elif protocol == "ICMPv6":
        icmp6 = packet.getlayer(IPv6).payload
        layers["transport"] = {
            "name": "ICMPv6",
            "type": int(getattr(icmp6, "type", 0)),
            "code": int(getattr(icmp6, "code", 0)),
            "checksum": int(getattr(icmp6, "cksum", 0) or 0),
        }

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
        "layers": layers,
    }
