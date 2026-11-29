import math
import unittest

from detection.live_feature_extractor import LiveFeatureExtractor


class TestLiveV4FeatureSchema(unittest.TestCase):
    def test_extractor_returns_all_v4_features_in_schema_order(self):
        flow = {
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

        features = LiveFeatureExtractor.extract(flow)
        expected = LiveFeatureExtractor.load_schema()

        self.assertEqual(len(expected), 69)
        self.assertEqual(list(features), expected)
        self.assertTrue(all(math.isfinite(float(value)) for value in features.values()))
        self.assertEqual(features["Destination Port"], 80)
        self.assertEqual(features["Flow Duration"], 500000.0)


if __name__ == "__main__":
    unittest.main()
