"""Streaming TCP SYN-flood detection for live packet capture.

The detector uses the same conservative thresholds as the offline TCP analyzer.
It counts distinct initial SYN attempts in a rolling window and only raises an
alert when both the packet threshold and incomplete-handshake ratio are met.
"""

from __future__ import annotations

from collections import deque
from hashlib import sha256
from scapy.layers.inet import IP, TCP
from scapy.layers.inet6 import IPv6

from detection.rules import (
    TCP_INCOMPLETE_RATIO_THRESHOLD,
    TCP_SYN_THRESHOLD,
    TCP_SYN_WINDOW_SECONDS,
)


class LiveTCPRuleDetector:
    """Detect high-rate TCP SYN attempts without completed handshakes."""

    def __init__(
        self,
        window_seconds: float = TCP_SYN_WINDOW_SECONDS,
        syn_threshold: int = TCP_SYN_THRESHOLD,
        incomplete_ratio_threshold: float = TCP_INCOMPLETE_RATIO_THRESHOLD,
        handshake_grace_seconds: float = 0.25,
    ) -> None:
        if window_seconds <= 0:
            raise ValueError("window_seconds must be positive")
        if syn_threshold < 1:
            raise ValueError("syn_threshold must be at least 1")
        if not 0.0 <= incomplete_ratio_threshold <= 1.0:
            raise ValueError("incomplete_ratio_threshold must be between 0 and 1")
        self.window_seconds = float(window_seconds)
        self.syn_threshold = int(syn_threshold)
        self.incomplete_ratio_threshold = float(incomplete_ratio_threshold)
        if handshake_grace_seconds < 0:
            raise ValueError("handshake_grace_seconds cannot be negative")
        self.handshake_grace_seconds = float(handshake_grace_seconds)
        self._attempts: deque[dict] = deque()
        self._sessions: dict[tuple, dict] = {}
        self._seen_attempts: set[tuple] = set()
        self._emitted: set[tuple[str, int]] = set()

    @staticmethod
    def _ip_pair(packet):
        if IP in packet:
            return packet[IP].src, packet[IP].dst
        if IPv6 in packet:
            return packet[IPv6].src, packet[IPv6].dst
        return None, None

    def _prune(self, now: float) -> None:
        cutoff = now - self.window_seconds
        while self._attempts and self._attempts[0]["timestamp"] < cutoff:
            old = self._attempts.popleft()
            self._sessions.pop(old["session_key"], None)
            self._seen_attempts.discard(old["session_key"])

    def process_packet(self, packet: object) -> dict | None:
        """Process one captured packet and return a newly qualified alert."""
        if TCP not in packet:
            return None
        src_ip, dst_ip = self._ip_pair(packet)
        if not src_ip or not dst_ip:
            return None

        tcp = packet[TCP]
        timestamp = float(getattr(packet, "time", 0.0))
        flags = int(tcp.flags)
        src_port, dst_port = int(tcp.sport), int(tcp.dport)
        is_syn, is_ack = bool(flags & 0x02), bool(flags & 0x10)

        if is_syn and not is_ack:
            session_key = (src_ip, src_port, dst_ip, dst_port, int(tcp.seq))
            if session_key not in self._seen_attempts:
                self._seen_attempts.add(session_key)
                session = {
                    "session_key": session_key,
                    "timestamp": timestamp,
                    "src_ip": src_ip,
                    "dst_ip": dst_ip,
                    "src_port": src_port,
                    "dst_port": dst_port,
                    "server_ack": None,
                    "completed": False,
                }
                self._sessions[session_key] = session
                self._attempts.append(session)

        elif is_syn and is_ack:
            for session in reversed(self._attempts):
                if (
                    session["src_ip"] == dst_ip
                    and session["dst_ip"] == src_ip
                    and session["src_port"] == dst_port
                    and session["dst_port"] == src_port
                    and int(tcp.ack) == ((int(session["session_key"][4]) + 1) % (2**32))
                ):
                    session["server_ack"] = (int(tcp.seq) + 1) % (2**32)
                    break

        elif is_ack and not is_syn:
            for session in reversed(self._attempts):
                if (
                    session["src_ip"] == src_ip
                    and session["dst_ip"] == dst_ip
                    and session["src_port"] == src_port
                    and session["dst_port"] == dst_port
                    and session["server_ack"] is not None
                    and int(tcp.ack) == session["server_ack"]
                ):
                    session["completed"] = True
                    break

        self._prune(timestamp)
        target_attempts = [
            attempt for attempt in self._attempts
            if attempt["dst_ip"] == dst_ip
        ]
        syn_count = len(target_attempts)
        if syn_count < self.syn_threshold:
            return None

        mature_attempts = [
            attempt for attempt in target_attempts
            if timestamp - attempt["timestamp"] >= self.handshake_grace_seconds
        ]
        if not mature_attempts:
            return None
        incomplete = sum(not attempt["completed"] for attempt in mature_attempts)
        incomplete_ratio = incomplete / len(mature_attempts)
        if incomplete_ratio < self.incomplete_ratio_threshold:
            return None

        bucket = int(timestamp // self.window_seconds)
        emitted_key = (dst_ip, bucket)
        if emitted_key in self._emitted:
            return None
        self._emitted.add(emitted_key)

        source = target_attempts[-1]
        identity = f"tcp-syn-flood|{dst_ip}|{bucket}"
        external_event_id = "trawiq-rule-" + sha256(identity.encode()).hexdigest()[:48]
        return {
            "external_event_id": external_event_id,
            "rule_id": "TCP_SYN_FLOOD",
            "rule_name": "TCP SYN Flood",
            "attack_type": "TCP SYN Flood",
            "severity": "HIGH",
            "timestamp": timestamp,
            "src_ip": source["src_ip"],
            "dst_ip": dst_ip,
            "src_port": source["src_port"],
            "dst_port": source["dst_port"],
            "description": (
                f"Detected {syn_count} initial TCP SYN attempts within "
                f"{self.window_seconds:g} second(s); "
                f"{incomplete_ratio:.0%} did not complete the TCP handshake."
            ),
            "evidence": {
                "syn_attempts": syn_count,
                "mature_attempts": len(mature_attempts),
                "incomplete_handshakes": incomplete,
                "incomplete_ratio": round(incomplete_ratio, 4),
                "window_seconds": self.window_seconds,
                "threshold": self.syn_threshold,
                "capture_source": "live",
            },
        }
