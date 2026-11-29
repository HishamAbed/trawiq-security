"""TRAWIQ Security command-line entry point.

Run 'python main.py --help' to see the supported project workflows.
"""
from __future__ import annotations

import argparse
import subprocess
import sys


def run_module(module: str, arguments: list[str]) -> int:
    """Run a project module with the current Python interpreter."""
    command = [sys.executable, "-m", module, *arguments]
    return subprocess.run(command, check=False).returncode


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="TRAWIQ Security - Network Intrusion Detection System"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    capture = subparsers.add_parser(
        "capture", help="Capture network traffic using the packet capture module"
    )
    capture.add_argument("--live", action="store_true", help="Enable live capture")
    capture.add_argument("--duration", type=int, default=30, help="Capture duration in seconds")
    capture.add_argument("--interface", help="Optional capture interface")

    detect = subparsers.add_parser(
        "detect", help="Run protocol-based detection against a PCAP file"
    )
    detect.add_argument("--pcap", required=True, help="Input PCAP file")
    detect.add_argument("--alerts-json", help="Optional JSON alert output")

    subparsers.add_parser(
        "check-ml", help="Load and validate the saved TRAWIQ V4 ML artifacts"
    )

    live_ml = subparsers.add_parser(
        "live-ml",
        help="Run live packet capture, flow extraction, V4 prediction, and optional backend ingestion",
    )
    live_ml.add_argument("--interface", help="Network interface name, e.g. Wi-Fi")
    live_ml.add_argument("--backend-url", help="Optional backend URL, e.g. http://127.0.0.1:8000")

    explain = subparsers.add_parser(
        "explain-alert", help="Explain an alert JSON file with offline triage guidance"
    )
    explain.add_argument("input", help="Input alert JSON file")
    explain.add_argument("--output", help="Optional output JSON file")

    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    if args.command == "capture":
        if args.duration <= 0:
            parser.error("--duration must be greater than zero")
        command = []
        if args.live:
            command.append("--live")
        command.extend(["--duration", str(args.duration)])
        if args.interface:
            command.extend(["--interface", args.interface])
        return run_module("capture.packet_capture", command)

    if args.command == "detect":
        command = ["--pcap", args.pcap]
        if args.alerts_json:
            command.extend(["--alerts-json", args.alerts_json])
        return run_module("detection.detector", command)

    if args.command == "check-ml":
        return run_module("ml_models.predict_v4", [])

    if args.command == "live-ml":
        command = []
        if args.interface:
            command.extend(["--interface", args.interface])
        if args.backend_url:
            command.extend(["--backend-url", args.backend_url])
        return run_module("detection.live_flow_capture", command)

    if args.command == "explain-alert":
        command = [args.input]
        if args.output:
            command.extend(["--output", args.output])
        return run_module("ai_assistant.explain_alert", command)

    parser.error("Unknown command")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
