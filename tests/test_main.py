"""Unit tests for VaultDrop."""

from __future__ import annotations

import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from src.main import compute_sha256, create_server


class TestVaultDrop(unittest.TestCase):
    def test_cli_help(self) -> None:
        result = subprocess.run(
            [sys.executable, "-m", "src.main", "--help"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0)
        self.assertIn("VaultDrop", result.stdout)
        self.assertIn("serve", result.stdout)

    def test_pin_protected_download_and_limit(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            sample = Path(tmpdir) / "secret.txt"
            payload = b"hello from vaultdrop\n"
            sample.write_bytes(payload)
            expected_sha = compute_sha256(sample)

            server, state, shutdown_event = create_server(
                file_path=sample,
                host="127.0.0.1",
                port=0,
                pin="123456",
                max_downloads=1,
                ttl_seconds=60,
            )
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            port = server.server_address[1]
            base = f"http://127.0.0.1:{port}"

            try:
                # Wrong PIN -> 403
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(f"{base}/download?pin=000000")
                self.assertEqual(ctx.exception.code, 403)
                ctx.exception.close()

                # Correct PIN -> 200 + SHA-256 header
                with urllib.request.urlopen(f"{base}/download?pin=123456") as resp:
                    self.assertEqual(resp.status, 200)
                    self.assertEqual(resp.headers.get("X-VaultDrop-SHA256"), expected_sha)
                    self.assertEqual(resp.read(), payload)

                self.assertTrue(shutdown_event.wait(timeout=2.0))

                # Second download -> 410 Gone
                with self.assertRaises(urllib.error.HTTPError) as ctx2:
                    urllib.request.urlopen(f"{base}/download?pin=123456")
                self.assertEqual(ctx2.exception.code, 410)
                ctx2.exception.close()
                self.assertEqual(state.downloads, 1)
            finally:
                server.shutdown()
                server.server_close()

    def test_ttl_expiry(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            sample = Path(tmpdir) / "expired.bin"
            sample.write_bytes(b"data")

            server, state, _ = create_server(
                file_path=sample,
                host="127.0.0.1",
                port=0,
                pin="999999",
                max_downloads=2,
                ttl_seconds=1,
            )
            state.created_at -= 5  # Force immediate expiry
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            port = server.server_address[1]

            try:
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(f"http://127.0.0.1:{port}/download?pin=999999")
                self.assertEqual(ctx.exception.code, 410)
                ctx.exception.close()
            finally:
                server.shutdown()
                server.server_close()


if __name__ == "__main__":
    unittest.main()
