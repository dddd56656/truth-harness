"""Zero-CDN local HTTP server for the interactive 「证据链质检墙」 dashboard."""

from __future__ import annotations

from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from typing import Any
from urllib.parse import urlparse

from .bundle import get_sample_dir, run_bundle, run_inline_bundle
from .evidence import parse_jsonl_entries, verify_chain_report
from .reporter import load_dashboard_html, render_markdown_certificate

MAX_REQUEST_BYTES = 2 * 1024 * 1024

_CSP_HEADER = (
    "default-src 'self'; "
    "script-src 'self' 'unsafe-inline'; "
    "style-src 'self' 'unsafe-inline'; "
    "connect-src 'self'; "
    "img-src 'self' data:; "
    "object-src 'none'; "
    "base-uri 'none'; "
    "frame-ancestors 'none'"
)


def _sample_payload(kind: str) -> dict[str, Any]:
    manifest = get_sample_dir(kind) / "truth_manifest.json"
    report = run_bundle(manifest)
    data = report.to_dict()
    data["certificate_md"] = render_markdown_certificate(report)
    data["sample_kind"] = kind
    return data


def make_handler() -> type[BaseHTTPRequestHandler]:
    dashboard_bytes = load_dashboard_html().encode("utf-8")

    class TruthHandler(BaseHTTPRequestHandler):
        server_version = "truth-harness/1.0"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_headers(self, status: int, content_type: str, length: int) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(length))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", _CSP_HEADER)
            self.end_headers()

        def _send_json(self, status: int, obj: Any) -> None:
            raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self._send_headers(status, "application/json; charset=utf-8", len(raw))
            self.wfile.write(raw)

        def _read_json_body(self) -> Any:
            length_str = self.headers.get("Content-Length", "0")
            try:
                length = int(length_str)
            except ValueError as exc:
                raise ValueError("Invalid Content-Length header") from exc
            if length < 0 or length > MAX_REQUEST_BYTES:
                raise ValueError(f"Request body exceeds limit ({MAX_REQUEST_BYTES} bytes)")
            raw = self.rfile.read(length) if length else b"{}"
            return json.loads(raw.decode("utf-8-sig", errors="strict"))

        def do_GET(self) -> None:  # noqa: N802
            path = urlparse(self.path).path
            if path in ("/", "/index.html"):
                self._send_headers(HTTPStatus.OK, "text/html; charset=utf-8", len(dashboard_bytes))
                self.wfile.write(dashboard_bytes)
                return
            if path == "/api/health":
                self._send_json(HTTPStatus.OK, {"ok": True, "service": "truth-harness", "version": "1.0.0"})
                return
            if path == "/api/sample/honest":
                self._send_json(HTTPStatus.OK, _sample_payload("honest"))
                return
            if path == "/api/sample/slop":
                self._send_json(HTTPStatus.OK, _sample_payload("slop"))
                return
            self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Not found: {path}"})

        def do_POST(self) -> None:  # noqa: N802
            path = urlparse(self.path).path
            try:
                body = self._read_json_body()
            except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return

            if not isinstance(body, dict):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "JSON body must be an object"})
                return

            if path == "/api/audit-inline":
                try:
                    if body.get("sample") in ("honest", "slop"):
                        self._send_json(HTTPStatus.OK, _sample_payload(str(body["sample"])))
                        return
                    report = run_inline_bundle(body)
                    data = report.to_dict()
                    data["certificate_md"] = render_markdown_certificate(report)
                    self._send_json(HTTPStatus.OK, data)
                except (ValueError, KeyError, TypeError) as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return

            if path == "/api/verify-chain":
                try:
                    if "entries" in body:
                        result = verify_chain_report(body["entries"])
                    elif "jsonl" in body:
                        entries = parse_jsonl_entries(str(body["jsonl"]))
                        result = verify_chain_report(entries)
                    else:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Provide 'entries' or 'jsonl'"})
                        return
                    self._send_json(HTTPStatus.OK, result)
                except (ValueError, TypeError, json.JSONDecodeError) as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Not found: {path}"})

    return TruthHandler


def create_server(host: str = "127.0.0.1", port: int = 8787) -> ThreadingHTTPServer:
    """Create a configured ThreadingHTTPServer bound locally by default."""
    return ThreadingHTTPServer((host, int(port)), make_handler())


def serve_forever(host: str = "127.0.0.1", port: int = 8787) -> None:
    httpd = create_server(host=host, port=port)
    bound_host, bound_port = httpd.server_address[:2]
    print(f"truth-harness 证据链质检墙运行中: http://{bound_host}:{bound_port}/", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
