
"""TRAWIQ Security - Live Feature Extractor.

69-feature extraction for TRAWIQ V4.
Payload-based packet statistics.
Time units: microseconds.

Note:
This implementation is a working prototype. Exact CICFlowMeter
parity must be validated against reference PCAP output.
"""

from pathlib import Path
import json
import math
import statistics


PROJECT_ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = PROJECT_ROOT / "ml_models" / "feature_schema_v4.json"


class LiveFeatureExtractor:

    ACTIVE_TIMEOUT_SECONDS = 5.0
    SUBFLOW_TIMEOUT_SECONDS = 1.0

    @staticmethod
    def mean(values):
        return statistics.mean(values) if values else 0.0

    @staticmethod
    def std(values):
        return statistics.stdev(values) if len(values) > 1 else 0.0

    @staticmethod
    def maximum(values):
        return max(values) if values else 0.0

    @staticmethod
    def minimum(values):
        return min(values) if values else 0.0

    @staticmethod
    def variance(values):
        return statistics.variance(values) if len(values) > 1 else 0.0

    @staticmethod
    def iat(timestamps):
        ordered = sorted(float(x) for x in timestamps)

        return [
            (ordered[i] - ordered[i - 1]) * 1_000_000
            for i in range(1, len(ordered))
        ]

    @staticmethod
    def flag_count(flags, bit):
        return sum(
            1 for flag in flags
            if int(flag) & bit
        )

    @staticmethod
    def active_idle_times(timestamps):
        ordered = sorted(float(x) for x in timestamps)

        if len(ordered) < 2:
            return [], []

        active = []
        idle = []

        active_start = ordered[0]
        previous = ordered[0]

        for current in ordered[1:]:
            gap = current - previous

            if gap > LiveFeatureExtractor.ACTIVE_TIMEOUT_SECONDS:
                active.append(
                    max(0.0, previous - active_start) * 1_000_000
                )

                idle.append(gap * 1_000_000)
                active_start = current

            previous = current

        active.append(
            max(0.0, previous - active_start) * 1_000_000
        )

        return active, idle

    @staticmethod
    def subflow_count(timestamps):
        """Count time-separated subflows."""

        ordered = sorted(float(x) for x in timestamps)

        if not ordered:
            return 0

        count = 1

        for i in range(1, len(ordered)):
            if (
                ordered[i] - ordered[i - 1]
                > LiveFeatureExtractor.SUBFLOW_TIMEOUT_SECONDS
            ):
                count += 1

        return count

    @staticmethod
    def load_schema():
        with open(SCHEMA_PATH, "r", encoding="utf-8") as file:
            schema = json.load(file)

        return schema["features"]

    @classmethod
    def extract(cls, flow):

        fwd_lengths = list(flow.get("fwd_lengths", []))
        bwd_lengths = list(flow.get("bwd_lengths", []))

        fwd_payload = list(
            flow.get("fwd_payload_lengths", fwd_lengths)
        )

        bwd_payload = list(
            flow.get("bwd_payload_lengths", bwd_lengths)
        )

        fwd_flags = list(flow.get("fwd_flags", []))
        bwd_flags = list(flow.get("bwd_flags", []))
        all_flags = fwd_flags + bwd_flags

        fwd_headers = list(flow.get("fwd_header_lengths", []))
        bwd_headers = list(flow.get("bwd_header_lengths", []))

        timestamps = list(flow.get("timestamps", []))
        fwd_timestamps = list(flow.get("fwd_timestamps", []))
        bwd_timestamps = list(flow.get("bwd_timestamps", []))

        all_lengths = fwd_lengths + bwd_lengths

        total_fwd = int(flow.get("fwd_packets", len(fwd_lengths)))
        total_bwd = int(flow.get("bwd_packets", len(bwd_lengths)))
        total_packets = total_fwd + total_bwd

        fwd_bytes = int(flow.get("fwd_bytes", sum(fwd_payload)))
        bwd_bytes = int(flow.get("bwd_bytes", sum(bwd_payload)))

        # Protect against inconsistent input data.
        if fwd_bytes != sum(fwd_payload):
            raise ValueError(
                "Forward byte total does not match forward payload lengths"
            )

        if bwd_bytes != sum(bwd_payload):
            raise ValueError(
                "Backward byte total does not match backward payload lengths"
            )

        if len(fwd_lengths) != total_fwd:
            raise ValueError("Forward packet count mismatch")

        if len(bwd_lengths) != total_bwd:
            raise ValueError("Backward packet count mismatch")

        start_time = float(flow.get("start_time", 0.0))
        last_seen = float(flow.get("last_seen", start_time))

        duration_seconds = max(0.0, last_seen - start_time)
        duration_us = duration_seconds * 1_000_000

        flow_iat = cls.iat(timestamps)
        fwd_iat = cls.iat(fwd_timestamps)
        bwd_iat = cls.iat(bwd_timestamps)

        if duration_seconds > 0:
            flow_bytes_per_second = (
                fwd_bytes + bwd_bytes
            ) / duration_seconds

            flow_packets_per_second = (
                total_packets / duration_seconds
            )

            fwd_packets_per_second = (
                total_fwd / duration_seconds
            )

            bwd_packets_per_second = (
                total_bwd / duration_seconds
            )
        else:
            flow_bytes_per_second = 0.0
            flow_packets_per_second = 0.0
            fwd_packets_per_second = 0.0
            bwd_packets_per_second = 0.0

        active_times, idle_times = cls.active_idle_times(timestamps)

        subflows = cls.subflow_count(timestamps)

        if subflows:
            subflow_fwd_packets = total_fwd / subflows
            subflow_fwd_bytes = fwd_bytes / subflows
            subflow_bwd_packets = total_bwd / subflows
            subflow_bwd_bytes = bwd_bytes / subflows
        else:
            subflow_fwd_packets = 0.0
            subflow_fwd_bytes = 0.0
            subflow_bwd_packets = 0.0
            subflow_bwd_bytes = 0.0

        protocol = flow.get("protocol", "TCP")

        init_fwd_window = int(
            flow.get("init_fwd_window", 0) or 0
        )

        init_bwd_window = int(
            flow.get("init_bwd_window", 0) or 0
        )

        active_data_packets = sum(
            1 for length in fwd_payload if length > 0
        )

        min_segment_size = (
            cls.minimum(fwd_headers)
            if protocol == "TCP" and fwd_headers
            else 0.0
        )

        packet_mean = cls.mean(all_lengths)

        features = {

            # 1-6
            "Destination Port": int(flow.get("dst_port", 0)),
            "Flow Duration": duration_us,
            "Total Fwd Packets": total_fwd,
            "Total Backward Packets": total_bwd,
            "Total Length of Fwd Packets": fwd_bytes,
            "Total Length of Bwd Packets": bwd_bytes,

            # 7-14
            "Fwd Packet Length Max": cls.maximum(fwd_lengths),
            "Fwd Packet Length Min": cls.minimum(fwd_lengths),
            "Fwd Packet Length Mean": cls.mean(fwd_lengths),
            "Fwd Packet Length Std": cls.std(fwd_lengths),

            "Bwd Packet Length Max": cls.maximum(bwd_lengths),
            "Bwd Packet Length Min": cls.minimum(bwd_lengths),
            "Bwd Packet Length Mean": cls.mean(bwd_lengths),
            "Bwd Packet Length Std": cls.std(bwd_lengths),

            # 15-16
            "Flow Bytes/s": flow_bytes_per_second,
            "Flow Packets/s": flow_packets_per_second,

            # 17-20
            "Flow IAT Mean": cls.mean(flow_iat),
            "Flow IAT Std": cls.std(flow_iat),
            "Flow IAT Max": cls.maximum(flow_iat),
            "Flow IAT Min": cls.minimum(flow_iat),

            # 21-25
            "Fwd IAT Total": sum(fwd_iat),
            "Fwd IAT Mean": cls.mean(fwd_iat),
            "Fwd IAT Std": cls.std(fwd_iat),
            "Fwd IAT Max": cls.maximum(fwd_iat),
            "Fwd IAT Min": cls.minimum(fwd_iat),

            # 26-30
            "Bwd IAT Total": sum(bwd_iat),
            "Bwd IAT Mean": cls.mean(bwd_iat),
            "Bwd IAT Std": cls.std(bwd_iat),
            "Bwd IAT Max": cls.maximum(bwd_iat),
            "Bwd IAT Min": cls.minimum(bwd_iat),

            # 31-34
            "Fwd PSH Flags": cls.flag_count(fwd_flags, 0x08),
            "Fwd URG Flags": cls.flag_count(fwd_flags, 0x20),
            "Fwd Header Length": sum(fwd_headers),
            "Bwd Header Length": sum(bwd_headers),

            # 35-36
            "Fwd Packets/s": fwd_packets_per_second,
            "Bwd Packets/s": bwd_packets_per_second,

            # 37-41
            "Min Packet Length": cls.minimum(all_lengths),
            "Max Packet Length": cls.maximum(all_lengths),
            "Packet Length Mean": packet_mean,
            "Packet Length Std": cls.std(all_lengths),
            "Packet Length Variance": cls.variance(all_lengths),

            # 42-49
            "FIN Flag Count": cls.flag_count(all_flags, 0x01),
            "SYN Flag Count": cls.flag_count(all_flags, 0x02),
            "RST Flag Count": cls.flag_count(all_flags, 0x04),
            "PSH Flag Count": cls.flag_count(all_flags, 0x08),
            "ACK Flag Count": cls.flag_count(all_flags, 0x10),
            "URG Flag Count": cls.flag_count(all_flags, 0x20),
            "CWE Flag Count": cls.flag_count(all_flags, 0x80),
            "ECE Flag Count": cls.flag_count(all_flags, 0x40),

            # 50-53
            "Down/Up Ratio": (
                total_bwd / total_fwd if total_fwd else 0.0
            ),

            "Average Packet Size": (
                (fwd_bytes + bwd_bytes) / total_packets
                if total_packets else 0.0
            ),

            "Avg Fwd Segment Size": (
                fwd_bytes / total_fwd if total_fwd else 0.0
            ),

            "Avg Bwd Segment Size": (
                bwd_bytes / total_bwd if total_bwd else 0.0
            ),

            # 54-57
            "Subflow Fwd Packets": subflow_fwd_packets,
            "Subflow Fwd Bytes": subflow_fwd_bytes,
            "Subflow Bwd Packets": subflow_bwd_packets,
            "Subflow Bwd Bytes": subflow_bwd_bytes,

            # 58-61
            "Init_Win_bytes_forward": init_fwd_window,
            "Init_Win_bytes_backward": init_bwd_window,
            "act_data_pkt_fwd": active_data_packets,
            "min_seg_size_forward": min_segment_size,

            # 62-65
            "Active Mean": cls.mean(active_times),
            "Active Std": cls.std(active_times),
            "Active Max": cls.maximum(active_times),
            "Active Min": cls.minimum(active_times),

            # 66-69
            "Idle Mean": cls.mean(idle_times),
            "Idle Std": cls.std(idle_times),
            "Idle Max": cls.maximum(idle_times),
            "Idle Min": cls.minimum(idle_times),
        }

        expected = cls.load_schema()

        if list(features.keys()) != expected:
            missing = [
                name for name in expected
                if name not in features
            ]

            extra = [
                name for name in features
                if name not in expected
            ]

            raise ValueError(
                f"Feature schema mismatch. Missing={missing}, Extra={extra}"
            )

        for name, value in features.items():
            if not math.isfinite(float(value)):
                raise ValueError(
                    f"Invalid numeric feature: {name}={value}"
                )

        return features


def main():

    print("=" * 70)
    print("TRAWIQ SECURITY - LIVE FEATURE EXTRACTOR")
    print("=" * 70)

    sample_flow = {
        "dst_port": 80,
        "protocol": "TCP",

        "start_time": 1000.0,
        "last_seen": 1000.5,

        "fwd_packets": 2,
        "bwd_packets": 1,

        "fwd_bytes": 40,
        "bwd_bytes": 30,

        "fwd_lengths": [0, 40],
        "bwd_lengths": [30],

        "fwd_payload_lengths": [0, 40],
        "bwd_payload_lengths": [30],

        "timestamps": [1000.0, 1000.2, 1000.5],
        "fwd_timestamps": [1000.0, 1000.2],
        "bwd_timestamps": [1000.5],

        "fwd_flags": [2, 8],
        "bwd_flags": [16],

        "fwd_header_lengths": [20, 20],
        "bwd_header_lengths": [20],

        "init_fwd_window": 8192,
        "init_bwd_window": 4096,
    }

    features = LiveFeatureExtractor.extract(sample_flow)

    for index, (name, value) in enumerate(
        features.items(), start=1
    ):
        print(f"{index:02d}. {name}: {value}")

    print("\nFeature count:", len(features))

    assert len(features) == 69

    assert features["Destination Port"] == 80
    assert features["Flow Duration"] == 500000.0

    assert features["Total Fwd Packets"] == 2
    assert features["Total Backward Packets"] == 1

    assert features["Total Length of Fwd Packets"] == 40
    assert features["Total Length of Bwd Packets"] == 30

    assert features["Subflow Fwd Packets"] == 2
    assert features["Subflow Fwd Bytes"] == 40
    assert features["Subflow Bwd Packets"] == 1
    assert features["Subflow Bwd Bytes"] == 30

    assert features["Avg Fwd Segment Size"] == 20
    assert features["Avg Bwd Segment Size"] == 30

    assert features["Flow Bytes/s"] == 140

    assert features["SYN Flag Count"] == 1
    assert features["PSH Flag Count"] == 1
    assert features["ACK Flag Count"] == 1

    assert features["Init_Win_bytes_forward"] == 8192
    assert features["Init_Win_bytes_backward"] == 4096

    assert features["act_data_pkt_fwd"] == 1
    assert features["min_seg_size_forward"] == 20

    assert list(features.keys()) == LiveFeatureExtractor.load_schema()

    print("\nSCHEMA ORDER: PASSED")
    print("FEATURE COUNT: PASSED")
    print("NUMERIC VALIDATION: PASSED")
    print("\nALL TESTS PASSED!")


if __name__ == "__main__":
    main()
