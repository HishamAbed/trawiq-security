"""TRAWIQ Security - Live Network Capture + AI Detection."""

import argparse
import os

from scapy.all import sniff

from detection.backend_ingest import BackendIngestClient
from detection.live_capture import LiveCapture
from detection.live_flow_manager import LiveFlowManager
from detection.live_feature_extractor import LiveFeatureExtractor
from ml_models.predict_v4 import TrawiqV4Predictor


def display_completed_flow(flow, predictor, backend_client=None):
    """Extract features, classify a flow, and optionally persist telemetry."""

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
        features = LiveFeatureExtractor.extract(flow)

        print("\n[FEATURE EXTRACTION]")
        print("Extracted features:", len(features))

        prediction = predictor.predict(features)

        print("\n[AI DETECTION]")
        print("Model:", prediction["model_version"])
        print("Predicted class:", prediction["predicted_label"])

        if "confidence" in prediction:
            print("Confidence:", f'{prediction["confidence"]:.6%}')

        if "decision_margin" in prediction:
            print("Decision margin:", f'{prediction["decision_margin"]:.6f}')

        if "probabilities" in prediction:
            print("\n[CLASS PROBABILITIES]")
            for label, probability in prediction["probabilities"].items():
                print(f"{label}: {probability:.6f}")

        print("\n[DETECTION STATUS]")
        if prediction["predicted_label"] == "BENIGN":
            print("No attack predicted by the V4 model.")
        else:
            print("UNCONFIRMED: Potential malicious traffic predicted.")
            print("This prediction is not proof of an attack.")
            print("Predicted class:", prediction["predicted_label"])

        if backend_client is not None:
            try:
                result = backend_client.ingest_completed_flow(
                    flow, prediction
                )
                print("\n[BACKEND INGESTION]")
                print("Flow and ML prediction stored successfully.")
                print("External flow ID:", result["external_flow_id"])
                print(
                    "Alerts created:",
                    result["detection"].get("alerts_created", 0),
                )
            except Exception as error:
                print("\n[BACKEND INGESTION ERROR]")
                print("Could not persist this flow:", error)

    except Exception as error:
        print("\n[ANALYSIS ERROR]")
        print(f"Could not analyze Flow {flow['flow_id']}: {error}")

    print("=" * 70)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Live Wi-Fi/network capture with TRAWIQ V4 prediction."
    )
    parser.add_argument(
        "--interface",
        help="Optional interface override. Automatically detects the default active adapter when omitted.",
    )
    parser.add_argument(
        "--backend-url",
        default=os.getenv("TRAWIQ_BACKEND_URL"),
        help=(
            "Optional TRAWIQ backend URL. Can also be set with "
            "TRAWIQ_BACKEND_URL."
        ),
    )
    args = parser.parse_args(argv)

    print("=" * 70)
    print("TRAWIQ SECURITY - LIVE AI NETWORK INTRUSION DETECTION")
    print("=" * 70)

    try:
        predictor = TrawiqV4Predictor()
    except Exception as error:
        print("\n[MODEL ERROR]")
        print("Could not load V4 model:", error)
        return 1

    print("\n[V4 MODEL]")
    print("Model loaded successfully.")
    print("Features:", len(predictor.feature_names))
    print("Classes:", len(predictor.classes))

    interface_manager = LiveCapture()
    interface_manager.display_interfaces()

    try:
        if args.interface:
            selected = next(
                (
                    interface
                    for interface in interface_manager.interfaces
                    if interface.name.lower() == args.interface.lower()
                ),
                None,
            )
            if selected is None:
                raise ValueError(
                    f"Interface not found: {args.interface}"
                )
        else:
            selected = interface_manager.get_default_interface()
            print("\n[AUTO INTERFACE DETECTION]")
            print("Selected active adapter:", selected.name)
            print("Adapter description:", getattr(selected, "description", "Unknown"))
            print("Adapter IPv4:", getattr(selected, "ip", None) or "Not available")
    except (ValueError, TypeError) as error:
        print("Invalid interface selection:", error)
        return 2
    except Exception as error:
        print("Interface selection failed:", error)
        return 2

    backend_client = None
    if args.backend_url:
        try:
            backend_client = BackendIngestClient(args.backend_url)
            print("Backend ingestion: ENABLED")
            print("Backend URL:", args.backend_url)
        except ValueError as error:
            print("Backend configuration error:", error)
            return 2
    else:
        print("Backend ingestion: DISABLED")
        print(
            "Set TRAWIQ_BACKEND_URL or pass --backend-url to send "
            "live data to the SOC dashboard."
        )

    def handle_completed_flow(flow):
        flow["capture_interface"] = selected.name
        display_completed_flow(flow, predictor, backend_client)

    flow_manager = LiveFlowManager(on_flow=handle_completed_flow)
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

    heartbeat_confirmed = False

    def sync_sensor_configuration():
        nonlocal selected, heartbeat_confirmed
        if backend_client is None:
            return

        try:
            discovered_interfaces = interface_manager.get_interfaces()
            response = backend_client.send_sensor_heartbeat(
                discovered_interfaces,
                selected.name,
            )
            requested_name = response.get("requested_interface") or selected.name
            if not heartbeat_confirmed:
                heartbeat_confirmed = True
                print("\n[SENSOR HEARTBEAT] Backend connection confirmed.")
                print("Sensor ID:", backend_client.sensor_id)
                print("Active interface:", selected.name)
                print("Requested interface:", requested_name)
            if requested_name == selected.name:
                return

            requested = next(
                (
                    interface for interface in interface_manager.interfaces
                    if interface.name == requested_name
                ),
                None,
            )
            if requested is None:
                print(
                    "\n[SENSOR CONTROL] Server requested an adapter that is no "
                    f"longer present: {requested_name}"
                )
                return

            previous_name = selected.name
            # Finish flows on the old interface before changing the active adapter.
            flow_manager.flush_all(reason="interface_changed")
            selected = requested
            print("\n" + "=" * 70)
            print("[SENSOR CONTROL] NETWORK INTERFACE UPDATED")
            print("Previous interface:", previous_name)
            print("New interface:", selected.name)
            print("IPv4:", getattr(selected, "ip", None) or "Not available")
            print("=" * 70)
        except Exception as error:
            # Continue local packet capture if the management heartbeat is
            # temporarily unavailable; retry on the next polling cycle.
            print("\n[SENSOR HEARTBEAT WARNING]", error)

    print("\n" + "=" * 70)
    print("TRAWIQ SECURITY - LIVE AI DETECTION")
    print("=" * 70)
    print("Interface:", selected.name)
    print("Capture status: STARTING")
    print("Flow management: ENABLED")
    print("Feature extraction: ENABLED")
    print("V4 AI prediction: ENABLED")
    print("Backend ingestion:", "ENABLED" if backend_client else "DISABLED")
    if backend_client:
        print("Remote interface selector: ENABLED")
        print("Sensor ID:", backend_client.sensor_id)
        sync_sensor_configuration()
        print("Heartbeat / interface polling: every 5 seconds")
    print("Press CTRL+C to stop.")
    print("=" * 70)

    capture_error = None
    try:
        while True:
            sync_sensor_configuration()
            try:
                sniff(
                    iface=selected,
                    prn=process_live_packet,
                    store=False,
                    timeout=5,
                )
            except KeyboardInterrupt:
                raise
            except Exception as error:
                capture_error = error
                print("\n[CAPTURE ERROR] Packet capture failed on interface:", selected.name)
                print("Reason:", error)
                print("Check that Npcap is installed, the adapter is enabled, and PowerShell has capture permissions.")
                break
    except KeyboardInterrupt:
        print("\nCapture stopped by user.")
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

    return 2 if capture_error is not None else 0


if __name__ == "__main__":
    raise SystemExit(main())
