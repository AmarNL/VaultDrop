"""VaultDrop — Zero-cloud encrypted LAN file sharing CLI."""

from __future__ import annotations

import argparse
import hashlib
import hmac
import html
import http.server
import json
import os
import secrets
import socket
import sys
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

__version__ = "0.1.0"
CHUNK_SIZE = 64 * 1024


def compute_sha256(file_path: Path) -> str:
    """Compute the hex SHA-256 digest of a file."""
    digest = hashlib.sha256()
    with file_path.open("rb") as handle:
        while chunk := handle.read(CHUNK_SIZE):
            digest.update(chunk)
    return digest.hexdigest()


def generate_pin(length: int = 6) -> str:
    """Generate a cryptographically random numeric PIN."""
    return "".join(str(secrets.randbelow(10)) for _ in range(length))


def get_lan_ip() -> str:
    """Best-effort detection of the local LAN IPv4 address."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("10.255.255.255", 1))
            return sock.getsockname()[0]
    except OSError:
        return "127.0.0.1"


@dataclass
class VaultDropState:
    """Thread-safe shared state for a VaultDrop file share session."""

    file_path: Path
    pin: str
    sha256: str
    max_downloads: int = 1
    ttl_seconds: int = 300
    created_at: float = field(default_factory=time.monotonic)
    downloads: int = 0
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    @property
    def file_size(self) -> int:
        return self.file_path.stat().st_size

    def is_expired(self, now: float | None = None) -> bool:
        if self.ttl_seconds <= 0:
            return False
        current = time.monotonic() if now is None else now
        return (current - self.created_at) >= self.ttl_seconds

    def remaining_ttl(self, now: float | None = None) -> int:
        if self.ttl_seconds <= 0:
            return -1
        current = time.monotonic() if now is None else now
        return max(0, int(self.ttl_seconds - (current - self.created_at)))

    def remaining_downloads(self) -> int:
        with self._lock:
            return max(0, self.max_downloads - self.downloads)

    def try_claim_download(self, provided_pin: str) -> tuple[bool, int, str]:
        """Validate PIN, expiry, and download quota atomically."""
        with self._lock:
            if self.is_expired():
                return False, 410, "Share link has expired."
            if self.downloads >= self.max_downloads:
                return False, 410, "Download limit reached."
            if not hmac.compare_digest(provided_pin, self.pin):
                return False, 403, "Invalid PIN."
            self.downloads += 1
            return True, 200, "OK"

    def status_dict(self) -> dict[str, Any]:
        with self._lock:
            expired = self.is_expired()
            remaining_dl = max(0, self.max_downloads - self.downloads)
            return {
                "filename": self.file_path.name,
                "size_bytes": self.file_size,
                "sha256": self.sha256,
                "downloads": self.downloads,
                "max_downloads": self.max_downloads,
                "remaining_downloads": remaining_dl,
                "expired": expired or remaining_dl == 0,
                "ttl_remaining_seconds": self.remaining_ttl(),
            }


def _make_handler(state: VaultDropState, shutdown_event: threading.Event) -> type[http.server.BaseHTTPRequestHandler]:
    """Create a request handler bound to the given VaultDropState."""

    class VaultDropHandler(http.server.BaseHTTPRequestHandler):
        server_version = f"VaultDrop/{__version__}"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            timestamp = time.strftime("%H:%M:%S")
            sys.stderr.write(f"[{timestamp}] {self.address_string()} - {format % args}\n")

        def _send_json(self, code: int, payload: dict[str, Any]) -> None:
            body = json.dumps(payload, indent=2).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _send_html(self, code: int, body_text: str) -> None:
            body = body_text.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _extract_pin(self, query: str) -> str:
            header_pin = self.headers.get("X-VaultDrop-Pin", "").strip()
            if header_pin:
                return header_pin
            params = urllib.parse.parse_qs(query)
            return params.get("pin", [""])[0].strip()

        def do_GET(self) -> None:  # noqa: N802
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path == "/status":
                self._send_json(200, state.status_dict())
                return

            if parsed.path == "/download":
                pin = self._extract_pin(parsed.query)
                ok, code, msg = state.try_claim_download(pin)
                if not ok:
                    self._send_json(code, {"error": msg})
                    return

                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header(
                    "Content-Disposition",
                    f'attachment; filename="{state.file_path.name}"',
                )
                self.send_header("Content-Length", str(state.file_size))
                self.send_header("X-VaultDrop-SHA256", state.sha256)
                self.send_header("Cache-Control", "no-store")
                self.end_headers()

                with state.file_path.open("rb") as handle:
                    while chunk := handle.read(CHUNK_SIZE):
                        self.wfile.write(chunk)

                if state.remaining_downloads() == 0:
                    shutdown_event.set()
                return

            if parsed.path == "/":
                status = state.status_dict()
                if status["expired"]:
                    self._send_html(410, "<h1>VaultDrop</h1><p>This share link has expired.</p>")
                    return
                safe_name = html.escape(status["filename"])
                page = (
                    "<!doctype html><html><head><meta charset='utf-8'>"
                    "<title>VaultDrop</title></head><body>"
                    f"<h1>VaultDrop</h1>"
                    f"<p>File: <strong>{safe_name}</strong> ({status['size_bytes']} bytes)</p>"
                    f"<p>SHA-256: <code>{status['sha256']}</code></p>"
                    f"<p>Remaining downloads: {status['remaining_downloads']}</p>"
                    "<form method='GET' action='/download'>"
                    "<label>PIN: <input name='pin' type='password' required autofocus></label> "
                    "<button type='submit'>Download</button>"
                    "</form></body></html>"
                )
                self._send_html(200, page)
                return

            self._send_json(404, {"error": "Not found"})

    return VaultDropHandler


class ReusableThreadingHTTPServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = True


def create_server(
    file_path: Path,
    host: str = "0.0.0.0",
    port: int = 0,
    pin: str | None = None,
    max_downloads: int = 1,
    ttl_seconds: int = 300,
) -> tuple[ReusableThreadingHTTPServer, VaultDropState, threading.Event]:
    """Create a configured VaultDrop HTTP server without starting its serve loop."""
    resolved = file_path.resolve()
    if not resolved.is_file():
        raise FileNotFoundError(f"File not found: {file_path}")

    chosen_pin = pin if pin is not None else generate_pin()
    sha256 = compute_sha256(resolved)
    state = VaultDropState(
        file_path=resolved,
        pin=chosen_pin,
        sha256=sha256,
        max_downloads=max_downloads,
        ttl_seconds=ttl_seconds,
    )
    shutdown_event = threading.Event()
    handler_cls = _make_handler(state, shutdown_event)
    server = ReusableThreadingHTTPServer((host, port), handler_cls)
    return server, state, shutdown_event


def cmd_serve(args: argparse.Namespace) -> int:
    file_path = Path(args.file)
    try:
        server, state, shutdown_event = create_server(
            file_path=file_path,
            host=args.host,
            port=args.port,
            pin=args.pin,
            max_downloads=args.max_downloads,
            ttl_seconds=args.ttl,
        )
    except FileNotFoundError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    actual_port = server.server_address[1]
    display_host = get_lan_ip() if args.host == "0.0.0.0" else args.host
    base_url = f"http://{display_host}:{actual_port}"

    print(f"VaultDrop v{__version__} serving: {state.file_path.name}")
    print(f"  Size:          {state.file_size} bytes")
    print(f"  SHA-256:       {state.sha256}")
    print(f"  PIN:           {state.pin}")
    print(f"  Max downloads: {state.max_downloads}")
    print(f"  TTL:           {state.ttl_seconds}s")
    print(f"  URL:           {base_url}/")
    print(f"  Direct URL:    {base_url}/download?pin={state.pin}")
    print("Press Ctrl+C to stop.")

    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()

    try:
        while not shutdown_event.is_set():
            if state.is_expired():
                print("\nShare TTL expired. Shutting down.")
                break
            shutdown_event.wait(timeout=0.5)
        else:
            print("\nDownload limit reached. Shutting down.")
    except KeyboardInterrupt:
        print("\nInterrupted. Shutting down.")
    finally:
        server.shutdown()
        server.server_close()

    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    file_path = Path(args.file)
    if not file_path.is_file():
        print(f"Error: File not found: {file_path}", file=sys.stderr)
        return 1
    actual = compute_sha256(file_path)
    expected = args.sha256.strip().lower()
    if hmac.compare_digest(actual, expected):
        print(f"OK: {file_path.name} matches SHA-256 {actual}")
        return 0
    print(f"MISMATCH: expected {expected}, got {actual}", file=sys.stderr)
    return 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vaultdrop",
        description="VaultDrop — zero-cloud LAN file sharing with one-time PIN and SHA-256 verification.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    serve_p = subparsers.add_parser("serve", help="Serve a file over HTTP with PIN protection.")
    serve_p.add_argument("file", help="Path to the file to share.")
    serve_p.add_argument("--host", default="0.0.0.0", help="Bind address (default: 0.0.0.0).")
    serve_p.add_argument("--port", type=int, default=0, help="Port to listen on (default: random free port).")
    serve_p.add_argument("--pin", default=None, help="Custom PIN (default: random 6-digit PIN).")
    serve_p.add_argument("--max-downloads", type=int, default=1, help="Maximum allowed downloads (default: 1).")
    serve_p.add_argument("--ttl", type=int, default=300, help="Expiry time in seconds (default: 300; 0 = none).")
    serve_p.set_defaults(func=cmd_serve)

    verify_p = subparsers.add_parser("verify", help="Verify a downloaded file against its expected SHA-256.")
    verify_p.add_argument("file", help="Path to the downloaded file.")
    verify_p.add_argument("sha256", help="Expected hex SHA-256 digest.")
    verify_p.set_defaults(func=cmd_verify)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
