"""Local development server for the TRAWIQ dashboard.

Serves the static dashboard and proxies API requests to the local FastAPI
backend. It binds to loopback by default so it is not exposed to the LAN.
"""
from __future__ import annotations

import argparse
import ipaddress
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import json
import sys
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

DASHBOARD_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = DASHBOARD_DIR.parent
sys.path.insert(0, str(PROJECT_ROOT))
PROXY_PREFIXES = ("/api/", "/health")


class DashboardHandler(SimpleHTTPRequestHandler):
    backend_url = "http://127.0.0.1:8000"

    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(DASHBOARD_DIR), **kwargs)

    def _proxy_api(self) -> None:
        parsed = urlsplit(self.path)
        if not parsed.path.startswith(PROXY_PREFIXES):
            self.send_error(404)
            return

        target = self.backend_url.rstrip("/") + self.path
        body = None
        if self.command in {"POST", "PUT", "PATCH"}:
            length = int(self.headers.get("Content-Length", "0"))
            if length > 2_000_000:
                self.send_error(413, "Request body too large")
                return
            body = self.rfile.read(length) if length else None

        headers = {}
        content_type = self.headers.get("Content-Type")
        if content_type:
            headers["Content-Type"] = content_type

        request = Request(target, data=body, headers=headers, method=self.command)
        try:
            response = urlopen(request, timeout=15)
            status_code = response.status
            response_body = response.read(5_000_001)
            response_headers = response.headers
        except HTTPError as error:
            status_code = error.code
            response_body = error.read(5_000_001)
            response_headers = error.headers
        except (URLError, TimeoutError) as error:
            message = ("Backend unavailable: " + str(error)).encode("utf-8")
            self.send_response(502)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(message)))
            self.end_headers()
            self.wfile.write(message)
            return

        if len(response_body) > 5_000_000:
            self.send_error(502, "Backend response too large")
            return

        self.send_response(status_code)
        response_type = response_headers.get("Content-Type")
        if response_type:
            self.send_header("Content-Type", response_type)
        self.send_header("Content-Length", str(len(response_body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(response_body)

    def _explain_alert(self) -> None:
        """Run the local offline alert explainer for one alert payload."""
        from ai_assistant.explain_alert import explain_alert

        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0 or length > 64_000:
            self.send_error(413 if length > 64_000 else 400, "Invalid request body size")
            return
        try:
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
            explanation = explain_alert(payload)
            response_body = json.dumps(
                explanation, ensure_ascii=False, default=str
            ).encode("utf-8")
        except (UnicodeDecodeError, json.JSONDecodeError, TypeError, ValueError) as error:
            self.send_error(400, str(error))
            return

        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(response_body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(response_body)

    def do_GET(self):
        if self.path.startswith(PROXY_PREFIXES):
            self._proxy_api()
        else:
            super().do_GET()

    def do_PATCH(self):
        self._proxy_api()

    def do_POST(self):
        if urlsplit(self.path).path == "/assistant/explain":
            self._explain_alert()
        else:
            self._proxy_api()

    def do_PUT(self):
        self._proxy_api()

    def log_message(self, format, *args):
        print("[dashboard] " + (format % args))


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the local TRAWIQ dashboard.")
    parser.add_argument("--host", default="127.0.0.1", help="Bind address (default: loopback only)")
    parser.add_argument("--port", type=int, default=5500)
    parser.add_argument("--backend", default="http://127.0.0.1:8000")
    args = parser.parse_args()

    if args.host not in {"127.0.0.1", "localhost", "::1"}:
        parser.error("For safety, this development server only binds to loopback.")
    if not 1 <= args.port <= 65535:
        parser.error("--port must be between 1 and 65535")
    backend = urlsplit(args.backend)
    try:
        backend_host = backend.hostname or ""
        is_loopback = (
            backend_host.lower() == "localhost"
            or ipaddress.ip_address(backend_host).is_loopback
        )
    except ValueError:
        is_loopback = False
    if backend.scheme != "http" or not is_loopback or backend.username or backend.password:
        parser.error("--backend must be an unauthenticated loopback HTTP URL.")

    DashboardHandler.backend_url = args.backend.rstrip("/")
    server = ThreadingHTTPServer((args.host, args.port), DashboardHandler)
    print(f"TRAWIQ dashboard: http://{args.host}:{args.port}")
    print(f"Backend proxy: {DashboardHandler.backend_url}")
    print("Development only; bound to loopback.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping dashboard server…")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
