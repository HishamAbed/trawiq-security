"""TRAWIQ Security - Live V4 Feature Diagnostics."""

import json
from pathlib import Path
from datetime import datetime

import numpy as np
from scapy.all import sniff

from detection.live_capture import LiveCapture
from detection.live_flow_manager import LiveFlowManager
from detection.live_feature_extractor import LiveFeatureExtractor
from ml_models.predict_v4 import TrawiqV4Predictor


PROJECT_ROOT = Path(__file__).resolve().parents[1]
OUTPUT_DIR = PROJECT_ROOT / "output"
OUTPUT_FILE = OUTPUT_DIR / "live_v4_diagnostics.json"

CAPTURE_DURATION = 60


def main():
    print("=" * 70)
    print("TRAWIQ SECURITY - LIVE V4 FEATURE DIAGNOSTICS")
    print("=" * 70)

    # Load the existing V4 model.
    predictor = TrawiqV4Predictor()

    print("\nV4 model loaded.")
    print("Expected features:", len(predictor.feature_names))

    # Discover and select the network interface.
    interface_manager = LiveCapture()
    interface_manager.display_interfaces()

    try:
        choice = int(input("\nSelect interface number: "))
        selected = interface_manager.select_interface(choice)
    except (ValueError, TypeError, Exception) as error:
        print("Interface selection failed:", error)
        return

    records = []
    errors = []

    def analyze_flow(flow):
        try:
            features = LiveFeatureExtractor.extract(flow)

            prediction = predictor.predict(features)

            # Transform features to inspect their scaled values.
            dataframe = predictor.prepare_features(features)
            scaled = predictor.scaler.transform(dataframe)[0]

            scaled_features = {
                name: float(value)
                for name, value in zip(
                    predictor.feature_names,
                    scaled,
                )
            }

            extreme_features = sorted(
                scaled_features.items(),
                key=lambda item: abs(item[1]),
                reverse=True,
            )[:15]

            record = {
                "flow": {
                    "flow_id": flow["flow_id"],
                    "protocol": flow["protocol"],
                    "src_ip": flow["src_ip"],
                    "dst_ip": flow["dst_ip"],
                    "src_port": flow["src_port"],
                    "dst_port": flow["dst_port"],
                    "forward_packets": flow["fwd_packets"],
                    "backward_packets": flow["bwd_packets"],
                    "forward_payload_bytes": flow["fwd_bytes"],
                    "backward_payload_bytes": flow["bwd_bytes"],
                    "duration_seconds": flow["duration"],
                    "close_reason": flow["close_reason"],
                },
                "features": features,
                "prediction": prediction,
                "scaled_feature_extremes": [
                    {
                        "name": name,
                        "scaled_value": value,
                    }
                    for name, value in extreme_features
                ],
            }

            records.append(record)

            print("\n" + "-" * 65)
            print("FLOW:", flow["flow_id"])
            print("Packets:", flow["fwd_packets"] + flow["bwd_packets"])
            print("Duration:", flow["duration"])
            print("Close reason:", flow["close_reason"])
            print("Prediction:", prediction["predicted_label"])
            print(
                "Confidence:",
                prediction.get("confidence", "Not available"),
            )

            print("\nLargest scaled feature values:")
            for name, value in extreme_features[:5]:
                print(f"  {name}: {value:.4f}")

        except Exception as error:
            errors.append({
                "flow_id": flow.get("flow_id"),
                "error": str(error),
            })
            print("\n[FLOW ANALYSIS ERROR]", error)

    manager = LiveFlowManager(on_flow=analyze_flow)

    captured_packets = 0

    def process_packet(packet):
        nonlocal captured_packets
        captured_packets += 1
        manager.process_packet(packet)

    print("\n" + "=" * 70)
    print("CAPTURE STARTED")
    print("Interface:", selected.name)
    print("Duration:", CAPTURE_DURATION, "seconds")
    print("V4 prediction: ENABLED")
    print("Generate normal network activity during capture.")
    print("=" * 70)

    close_reason = "diagnostic_capture_timeout"

    try:
        sniff(
            iface=selected,
            prn=process_packet,
            store=False,
            timeout=CAPTURE_DURATION,
        )

    except KeyboardInterrupt:
        close_reason = "user_stopped"
        print("\nCapture stopped by user.")

    except Exception as error:
        close_reason = "capture_error"
        print("\nCapture error:", error)

    finally:
        manager.flush_all(reason=close_reason)

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    report = {
        "generated_at": datetime.now().isoformat(),
        "model_version": "V4",
        "interface": selected.name,
        "capture_duration_seconds": CAPTURE_DURATION,
        "captured_packets": captured_packets,
        "completed_flows": len(records),
        "analysis_errors": errors,
        "flows": records,
    }

    with OUTPUT_FILE.open("w", encoding="utf-8") as file:
        json.dump(
            report,
            file,
            indent=4,
            ensure_ascii=False,
        )

    print("\n" + "=" * 70)
    print("DIAGNOSTIC CAPTURE SUMMARY")
    print("=" * 70)
    print("Captured packets:", captured_packets)
    print("Analyzed flows:", len(records))
    print("Analysis errors:", len(errors))
    print("Saved report:", OUTPUT_FILE)

    print("\nPrediction summary:")
    for record in records:
        flow = record["flow"]
        prediction = record["prediction"]

        print(
            f'Flow {flow["flow_id"]}: '
            f'{prediction["predicted_label"]} | '
            f'Packets: {flow["forward_packets"] + flow["backward_packets"]} | '
            f'Close: {flow["close_reason"]}'
        )

    if not records:
        print("\nNo completed flows were available for analysis.")

    print("\nDIAGNOSTIC TEST FINISHED.")
    print("=" * 70)


if __name__ == "__main__":
    main()
