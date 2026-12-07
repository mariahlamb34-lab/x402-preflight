"""Tests for CLI exit codes, verify-receipt, remote-preview, and stdio MCP server."""

from __future__ import annotations

import base64
import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from x402_preflight.cli import main as cli_main
from x402_preflight.ed25519 import public_key_from_seed, sign
from x402_preflight.receipt import (
    RECEIPT_SCHEMA,
    build_receipt_canonical_message,
    compute_request_sha256,
    compute_response_sha256,
)

ROOT = Path(__file__).resolve().parents[1]
EVM_PAY_TO = "0x97909C29c73F373DB97219b523137895E58bEBb9"
BASE_USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"


def _build_signed_sample() -> tuple[dict[str, Any], dict[str, Any]]:
    seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    pub = public_key_from_seed(seed)
    pub_hex = pub.hex()
    key_id = f"neonlive-ed25519-{pub_hex[:16]}"
    key_doc = {
        "schema": "neonlive.receipt.key.v1",
        "algorithm": "Ed25519",
        "key_id": key_id,
        "public_key_hex": pub_hex,
    }
    payload = {
        "ok": True,
        "sample": True,
        "verdict": "PASS",
        "safe_to_pay": True,
    }
    receipt = {
        "schema": RECEIPT_SCHEMA,
        "key_id": key_id,
        "endpoint": "/api/v1/preview/preflight",
        "timestamp": "2026-12-07T12:00:00.000Z",
        "request_sha256": compute_request_sha256("GET", "/api/v1/preview/preflight"),
        "response_sha256": compute_response_sha256(payload),
        "payment_network": None,
        "payment_tx": None,
        "signer_pubkey": pub_hex,
        "signature_ed25519": "",
    }
    receipt["signature_ed25519"] = sign(seed, build_receipt_canonical_message(receipt)).hex()
    full = dict(payload)
    full["receipt"] = receipt
    return full, key_doc


SAMPLE_DOC, KEY_DOC = _build_signed_sample()


class _MockServerHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send_json(self, status: int, body: Any, headers: dict[str, str] | None = None) -> None:
        raw = json.dumps(body).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        if headers:
            for k, v in headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        if self.path == "/pass":
            payload = {
                "x402Version": 2,
                "accepts": [
                    {
                        "scheme": "exact",
                        "network": "eip155:8453",
                        "amount": "3000",
                        "asset": BASE_USDC,
                        "payTo": EVM_PAY_TO,
                    }
                ],
            }
            hdr = base64.b64encode(json.dumps(payload).encode("utf-8")).decode("ascii")
            self._send_json(402, payload, {"PAYMENT-REQUIRED": hdr})
            return
        if self.path == "/caution":
            payload = {
                "x402Version": 1,
                "accepts": [
                    {
                        "scheme": "exact",
                        "network": "base",
                        "maxAmountRequired": "3000",
                        "asset": BASE_USDC,
                        "payTo": EVM_PAY_TO,
                    }
                ],
            }
            self._send_json(402, payload)
            return
        if self.path == "/block":
            self._send_json(200, {"ok": True})
            return
        if self.path == "/preview":
            self._send_json(200, SAMPLE_DOC)
            return
        if self.path == "/key.json":
            self._send_json(200, KEY_DOC)
            return
        self._send_json(404, {"error": "not_found"})


class TestCliAndMcp(unittest.TestCase):
    server: ThreadingHTTPServer
    thread: threading.Thread
    base_url: str

    @classmethod
    def setUpClass(cls) -> None:
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _MockServerHandler)
        cls.base_url = f"http://127.0.0.1:{cls.server.server_address[1]}"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=3)

    def test_cli_check_exit_codes(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc_pass = cli_main(["check", f"{self.base_url}/pass", "--allow-private", "--json"])
        self.assertEqual(rc_pass, 0)
        self.assertEqual(json.loads(buf.getvalue())["verdict"], "PASS")

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc_caution = cli_main(["check", f"{self.base_url}/caution", "--allow-private", "--json"])
        self.assertEqual(rc_caution, 0)
        self.assertEqual(json.loads(buf.getvalue())["verdict"], "CAUTION")

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc_strict = cli_main(
                ["check", f"{self.base_url}/caution", "--allow-private", "--strict", "--json"]
            )
        self.assertEqual(rc_strict, 2)

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc_block = cli_main(["check", f"{self.base_url}/block", "--allow-private", "--json"])
        self.assertEqual(rc_block, 3)

    def test_cli_verify_receipt_and_remote_preview(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sample_path = Path(td) / "sample.json"
            key_path = Path(td) / "key.json"
            sample_path.write_text(json.dumps(SAMPLE_DOC), encoding="utf-8")
            key_path.write_text(json.dumps(KEY_DOC), encoding="utf-8")

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc_ok = cli_main(
                    ["verify-receipt", str(sample_path), "--key-file", str(key_path), "--json"]
                )
            self.assertEqual(rc_ok, 0)
            self.assertTrue(json.loads(buf.getvalue())["valid"])

            bad_doc = dict(SAMPLE_DOC, verdict="BLOCK")
            bad_path = Path(td) / "bad.json"
            bad_path.write_text(json.dumps(bad_doc), encoding="utf-8")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc_bad = cli_main(
                    ["verify-receipt", str(bad_path), "--key-file", str(key_path), "--json"]
                )
            self.assertEqual(rc_bad, 3)
            self.assertFalse(json.loads(buf.getvalue())["valid"])

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc_rem = cli_main(
                [
                    "remote-preview",
                    "--preview-url",
                    f"{self.base_url}/preview",
                    "--key-url",
                    f"{self.base_url}/key.json",
                    "--allow-private",
                    "--json",
                ]
            )
        self.assertEqual(rc_rem, 0)
        self.assertTrue(json.loads(buf.getvalue())["valid"])

    def test_cli_verify_receipt_stdin(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            key_path = Path(td) / "key.json"
            key_path.write_text(json.dumps(KEY_DOC), encoding="utf-8")
            orig_stdin = sys.stdin
            sys.stdin = io.StringIO(json.dumps(SAMPLE_DOC))
            buf = io.StringIO()
            try:
                with redirect_stdout(buf):
                    rc = cli_main(["verify-receipt", "-", "--key-file", str(key_path), "--json"])
            finally:
                sys.stdin = orig_stdin
            self.assertEqual(rc, 0)
            self.assertTrue(json.loads(buf.getvalue())["valid"])

    def test_mcp_stdio_round_trip(self) -> None:
        env = dict(os.environ)
        env["PYTHONPATH"] = str(ROOT / "src")
        proc = subprocess.Popen(
            [sys.executable, "-m", "x402_preflight.cli", "mcp"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
        )
        assert proc.stdin is not None and proc.stdout is not None

        def send_cl(obj: dict[str, Any]) -> None:
            raw = json.dumps(obj).encode("utf-8")
            proc.stdin.write(f"Content-Length: {len(raw)}\r\n\r\n".encode("ascii") + raw)
            proc.stdin.flush()

        def recv_cl() -> dict[str, Any]:
            headers: dict[str, str] = {}
            while True:
                line = proc.stdout.readline()
                if not line:
                    raise RuntimeError("Unexpected EOF from MCP server")
                if line in (b"\r\n", b"\n"):
                    break
                k, v = line.decode("ascii").split(":", 1)
                headers[k.strip().lower()] = v.strip()
            body = proc.stdout.read(int(headers["content-length"]))
            return json.loads(body.decode("utf-8"))

        try:
            send_cl({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
            init_resp = recv_cl()
            self.assertEqual(init_resp["id"], 1)
            self.assertEqual(init_resp["result"]["serverInfo"]["name"], "x402-preflight")

            # Notification (no id -> no response)
            send_cl({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}})

            send_cl({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
            list_resp = recv_cl()
            tool_names = [t["name"] for t in list_resp["result"]["tools"]]
            self.assertEqual(tool_names, ["x402_preflight_check", "x402_verify_receipt"])

            send_cl(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "x402_preflight_check",
                        "arguments": {
                            "url": f"{self.base_url}/pass",
                            "max_price_usd": 0.01,
                            "allow_private": True,
                        },
                    },
                }
            )
            chk_resp = recv_cl()
            self.assertFalse(chk_resp["result"]["isError"])
            self.assertEqual(chk_resp["result"]["structuredContent"]["verdict"], "PASS")

            send_cl(
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {
                        "name": "x402_verify_receipt",
                        "arguments": {"receipt": SAMPLE_DOC, "key_doc": KEY_DOC},
                    },
                }
            )
            ver_resp = recv_cl()
            self.assertFalse(ver_resp["result"]["isError"])
            self.assertTrue(ver_resp["result"]["structuredContent"]["valid"])
        finally:
            proc.stdin.close()
            proc.wait(timeout=5)
            stderr_out = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
            if proc.stdout:
                proc.stdout.close()
            if proc.stderr:
                proc.stderr.close()
            self.assertEqual(proc.returncode, 0, f"MCP stderr: {stderr_out}")


if __name__ == "__main__":
    unittest.main()
