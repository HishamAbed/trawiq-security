"""Small shared helpers used by protocol analyzers."""

from collections import deque
from pathlib import Path

from scapy.all import IP, IPv6


def ensure_pcap_exists(pcap_path):
    path = Path(pcap_path)
    if not path.is_file():
        raise FileNotFoundError(f"PCAP file not found: {path}")
    return path


def get_ip_pair(packet):
    if IP in packet:
        return packet[IP].src, packet[IP].dst
    if IPv6 in packet:
        return packet[IPv6].src, packet[IPv6].dst
    return None, None


def peak_event_count(events, window_seconds):
    """Return max event count and its window-end timestamp for sorted times."""
    times = sorted(float(value) for value in events)
    active = deque()
    peak = 0
    peak_time = None
    for timestamp in times:
        cutoff = timestamp - window_seconds
        while active and active[0] < cutoff:
            active.popleft()
        active.append(timestamp)
        if len(active) > peak:
            peak = len(active)
            peak_time = timestamp
    return peak, peak_time


def peak_unique_count(events, window_seconds):
    """Return peak number of unique values in any sliding time window."""
    ordered = sorted((float(ts), value) for ts, value in events)
    active = deque()
    counts = {}
    peak = 0
    peak_time = None
    for timestamp, value in ordered:
        cutoff = timestamp - window_seconds
        while active and active[0][0] < cutoff:
            _, old_value = active.popleft()
            counts[old_value] -= 1
            if counts[old_value] == 0:
                del counts[old_value]
        active.append((timestamp, value))
        counts[value] = counts.get(value, 0) + 1
        if len(counts) > peak:
            peak = len(counts)
            peak_time = timestamp
    return peak, peak_time
