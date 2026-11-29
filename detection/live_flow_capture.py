
"""TRAWIQ Security - Live Network Capture + AI Detection."""

from scapy.all import sniff

from detection.live_capture import LiveCapture
from detection.live_flow_manager import LiveFlowManager
from detection.live_feature_extractor import LiveFeatureExtractor
from ml_models.predict_v4 import TrawiqV4Predictor


def display_completed_flow(flow, predictor):
    """Extract features and classify a completed network flow."""

    print("\n" + "=" * 70)
    print("TRAWIQ SECURITY - NETWORK FLOW ANALYSIS")
    print("=" * 70)

    print("Flow ID:", flow["flow_id"])
    print("Protocol:", flow["protocol"])
    print("Source:", f'{flow["src_ip"]}:{flow["src_port"]}')
    print("Destination:", f'{flow["dst_ip"]}:{flow["dst_port"]}')
    print("Forward packets:", flow["fwd_packets"])
    print("Backward packets:", flow["bwd_packets"])
    print("Forward payload bytes:", flow["fwd_bytes"])
    print("Backward payload bytes:", flow["bwd_bytes"])
    print("Duration:", round(flow["duration"], 6), "seconds")
    print("Close reason:", flow["close_reason"])

    try:
        # Step 1: Extract the 69 ML features
        features = LiveFeatureExtractor.extract(flow)

        print("\n[FEATURE EXTRACTION]")
        print("Extracted features:", len(features))

        # Step 2: Predict using the existing V4 model
        prediction = predictor.predict(features)

        print("\n[AI DETECTION]")
        print("Model:", prediction["model_version"])
        print("Predicted class:", prediction["predicted_label"])

        if "confidence" in prediction:
            print(
                "Confidence:",
                f'{prediction["confidence"]:.6%}'
            )

        if "decision_margin" in prediction:
            print(
                "Decision margin:",
                f'{prediction["decision_margin"]:.6f}'
            )

        # Step 3: Display the class probabilities
        if "probabilities" in prediction:
            print("\n[CLASS PROBABILITIES]")

            for label, probability in prediction["probabilities"].items():
                print(f"{label}: {probability:.6f}")

        print("\n[DETECTION STATUS]")
        if prediction["predicted_label"] == "BENIGN":
            print("No attack detected by the V4 model.")
        else:
            print("WARNING: Potential malicious traffic detected!")
            print("Detected class:", prediction["predicted_label"])

    except Exception as error:
        print("\n[ANALYSIS ERROR]")
        print(f"Could not analyze Flow {flow['flow_id']}: {error}")

    print("=" * 70)


def main():
    print("=" * 70)
    print("TRAWIQ SECURITY - LIVE AI NETWORK INTRUSION DETECTION")
    print("=" * 70)

    # Load V4 once, not for every network flow.
    try:
        predictor = TrawiqV4Predictor()
    except Exception as error:
        print("\n[MODEL ERROR]")
        print("Could not load V4 model:", error)
        return

    print("\n[V4 MODEL]")
    print("Model loaded successfully.")
    print("Features:", len(predictor.feature_names))
    print("Classes:", len(predictor.classes))

    # Discover available network interfaces.
    interface_manager = LiveCapture()
    interface_manager.display_interfaces()

    try:
        choice = int(input("\nSelect interface number: "))
        selected = interface_manager.select_interface(choice)

    except (ValueError, TypeError) as error:
        print("Invalid interface selection:", error)
        return

    except Exception as error:
        print("Interface selection failed:", error)
        return

    # Connect completed flows to the ML pipeline.
    flow_manager = LiveFlowManager(
        on_flow=lambda flow: display_completed_flow(flow, predictor)
    )

    captured_packets = 0

    def process_live_packet(packet):
        nonlocal captured_packets

        captured_packets += 1
        flow_manager.process_packet(packet)

        if captured_packets % 100 == 0:
            stats = flow_manager.get_stats()

            print(
                f"\n[CAPTURE] Packets: {captured_packets} | "
                f"Active flows: {stats['active_flows']} | "
                f"Completed flows: {stats['completed_flows']}"
            )

    print("\n" + "=" * 70)
    print("TRAWIQ SECURITY - LIVE AI DETECTION")
    print("=" * 70)
    print("Interface:", selected.name)
    print("Capture status: RUNNING")
    print("Flow management: ENABLED")
    print("Feature extraction: ENABLED")
    print("V4 AI prediction: ENABLED")
    print("Press CTRL+C to stop.")
    print("=" * 70)

    try:
        sniff(
            iface=selected,
            prn=process_live_packet,
            store=False,
        )

    except KeyboardInterrupt:
        print("\nCapture stopped by user.")

    except Exception as error:
        print("\nCapture error:", error)

    finally:
        print("\nFlushing remaining active flows...")
        flow_manager.flush_all()

        print("\n" + "=" * 70)
        print("LIVE AI DETECTION SUMMARY")
        print("=" * 70)
        print("Captured packets:", captured_packets)

        for name, value in flow_manager.get_stats().items():
            print(f"{name.replace('_', ' ').title()}: {value}")

        print("=" * 70)


if __name__ == "__main__":
    main()
