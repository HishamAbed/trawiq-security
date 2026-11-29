
"""TRAWIQ Security - Live Flow Manager."""

from scapy.all import IP, IPv6, TCP, UDP


class LiveFlowManager:
    """Build bidirectional TCP/UDP flows for CICFlowMeter-style features."""

    TCP_TIMEOUT = 120
    UDP_TIMEOUT = 30

    TCP_FLAG_BITS = {
        "F": 0x01,
        "S": 0x02,
        "R": 0x04,
        "P": 0x08,
        "A": 0x10,
        "U": 0x20,
        "E": 0x40,
        "C": 0x80,
    }

    def __init__(self, on_flow=None):
        self.active_flows = {}
        self.on_flow = on_flow
        self.completed_flows = 0
        self.ignored_packets = 0
        self.next_flow_id = 1

    @classmethod
    def encode_tcp_flags(cls, flags):
        value = 0
        for flag in str(flags):
            value |= cls.TCP_FLAG_BITS.get(flag, 0)
        return value

    @staticmethod
    def get_packet_info(packet):
        if IP in packet:
            network = packet[IP]
            version = 4
            src_ip = network.src
            dst_ip = network.dst
            protocol_number = int(network.proto)
            network_header_length = int(network.ihl or 5) * 4

        elif IPv6 in packet:
            network = packet[IPv6]
            version = 6
            src_ip = network.src
            dst_ip = network.dst
            protocol_number = int(network.nh)
            network_header_length = 40

        else:
            return None

        if TCP in packet:
            transport = packet[TCP]
            protocol_name = "TCP"
            transport_header_length = int(
                transport.dataofs or 5
            ) * 4
            tcp_flags = str(transport.flags)
            tcp_window = int(transport.window)
            payload_length = len(bytes(transport.payload))

        elif UDP in packet:
            transport = packet[UDP]
            protocol_name = "UDP"
            transport_header_length = 8
            tcp_flags = ""
            tcp_window = 0
            payload_length = len(bytes(transport.payload))

        else:
            return None

        return {
            "timestamp": float(packet.time),
            "version": version,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": int(transport.sport),
            "dst_port": int(transport.dport),
            "protocol": protocol_name,
            "protocol_number": protocol_number,

            # CICFlowMeter-style payload measurements
            "payload_length": payload_length,

            # Retained separately for diagnostics
            "ip_packet_length": len(network),
            "network_header_length": network_header_length,
            "transport_header_length": transport_header_length,

            "tcp_flags": tcp_flags,
            "tcp_flags_value": LiveFlowManager.encode_tcp_flags(
                tcp_flags
            ),
            "tcp_window": tcp_window,
        }

    @staticmethod
    def make_flow_key(info):
        source = (info["src_ip"], info["src_port"])
        destination = (info["dst_ip"], info["dst_port"])

        return (
            info["version"],
            info["protocol"],
            tuple(sorted((source, destination))),
        )

    def create_flow(self, info):
        source = (info["src_ip"], info["src_port"])
        destination = (info["dst_ip"], info["dst_port"])

        flow = {
            "flow_id": self.next_flow_id,
            "version": info["version"],
            "protocol": info["protocol"],
            "protocol_number": info["protocol_number"],

            "src_ip": info["src_ip"],
            "dst_ip": info["dst_ip"],
            "src_port": info["src_port"],
            "dst_port": info["dst_port"],

            "initiator": source,
            "responder": destination,

            "start_time": info["timestamp"],
            "last_seen": info["timestamp"],

            "fwd_packets": 0,
            "bwd_packets": 0,

            # These byte totals now represent payload bytes.
            "fwd_bytes": 0,
            "bwd_bytes": 0,

            # Packet-length features use payload lengths.
            "fwd_lengths": [],
            "bwd_lengths": [],

            "fwd_payload_lengths": [],
            "bwd_payload_lengths": [],

            "fwd_header_lengths": [],
            "bwd_header_lengths": [],

            "fwd_network_header_lengths": [],
            "bwd_network_header_lengths": [],

            "fwd_ip_packet_lengths": [],
            "bwd_ip_packet_lengths": [],

            "fwd_timestamps": [],
            "bwd_timestamps": [],
            "timestamps": [],

            "fwd_flags": [],
            "bwd_flags": [],

            "fwd_tcp_windows": [],
            "bwd_tcp_windows": [],

            "init_fwd_window": 0,
            "init_bwd_window": 0,

            "fin_senders": set(),
            "closed": False,
        }

        self.next_flow_id += 1
        return flow

    def add_packet(self, flow, info):
        source = (info["src_ip"], info["src_port"])
        is_forward = source == flow["initiator"]
        direction = "fwd" if is_forward else "bwd"

        payload_length = info["payload_length"]

        flow[f"{direction}_packets"] += 1
        flow[f"{direction}_bytes"] += payload_length

        flow[f"{direction}_lengths"].append(payload_length)
        flow[f"{direction}_payload_lengths"].append(payload_length)

        flow[f"{direction}_header_lengths"].append(
            info["transport_header_length"]
        )

        flow[f"{direction}_network_header_lengths"].append(
            info["network_header_length"]
        )

        flow[f"{direction}_ip_packet_lengths"].append(
            info["ip_packet_length"]
        )

        flow[f"{direction}_timestamps"].append(info["timestamp"])
        flow["timestamps"].append(info["timestamp"])

        if info["protocol"] == "TCP":
            flow[f"{direction}_flags"].append(
                info["tcp_flags_value"]
            )

            flow[f"{direction}_tcp_windows"].append(
                info["tcp_window"]
            )

            if is_forward:
                if flow["fwd_packets"] == 1:
                    flow["init_fwd_window"] = info["tcp_window"]
            else:
                # CICFlowMeter updates the backward initial window
                # when backward packets are processed.
                flow["init_bwd_window"] = info["tcp_window"]

        flow["last_seen"] = max(
            flow["last_seen"],
            info["timestamp"],
        )

        flow.setdefault("packets", []).append({
            **info,
            "direction": direction,
        })

        if info["protocol"] == "TCP":
            flags = info["tcp_flags"]

            if "F" in flags:
                flow["fin_senders"].add(source)

            if "R" in flags:
                return True

            if len(flow["fin_senders"]) == 2:
                return True

        return False

    def complete_flow(self, key, reason):
        flow = self.active_flows.pop(key, None)

        if flow is None:
            return

        flow["closed"] = True
        flow["close_reason"] = reason

        flow["duration"] = max(
            0.0,
            flow["last_seen"] - flow["start_time"],
        )

        self.completed_flows += 1

        if self.on_flow:
            self.on_flow(flow)

    def expire_flows(self, current_time):
        expired = []

        for key, flow in self.active_flows.items():
            timeout = (
                self.TCP_TIMEOUT
                if flow["protocol"] == "TCP"
                else self.UDP_TIMEOUT
            )

            if current_time - flow["last_seen"] >= timeout:
                expired.append(key)

        for key in expired:
            self.complete_flow(key, "idle_timeout")

    def process_packet(self, packet):
        info = self.get_packet_info(packet)

        if info is None:
            self.ignored_packets += 1
            return

        self.expire_flows(info["timestamp"])

        key = self.make_flow_key(info)

        if key not in self.active_flows:
            self.active_flows[key] = self.create_flow(info)

        flow = self.active_flows[key]
        should_close = self.add_packet(flow, info)

        if should_close:
            self.complete_flow(key, "tcp_closed")

    def flush_all(self, reason="capture_stopped"):
        for key in list(self.active_flows):
            self.complete_flow(key, reason)

    def get_stats(self):
        return {
            "active_flows": len(self.active_flows),
            "completed_flows": self.completed_flows,
            "ignored_packets": self.ignored_packets,
            "next_flow_id": self.next_flow_id,
        }


def main():
    manager = LiveFlowManager()

    print("=" * 68)
    print("TRAWIQ SECURITY - LIVE FLOW MANAGER")
    print("=" * 68)

    print("Flow manager initialized successfully.")
    print("Bidirectional tracking: Enabled")
    print("TCP/UDP support: Enabled")
    print("Payload-based byte counting: Enabled")
    print("TCP flags and windows: Enabled")
    print("Per-direction timestamps: Enabled")
    print("IP and transport headers: Stored separately")

    print("\nTimeout settings:")
    print("TCP:", manager.TCP_TIMEOUT, "seconds")
    print("UDP:", manager.UDP_TIMEOUT, "seconds")

    print("\nLive Flow Manager is ready.")


if __name__ == "__main__":
    main()
