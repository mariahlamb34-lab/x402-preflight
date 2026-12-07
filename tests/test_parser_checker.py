"""Integration tests for x402 parser and HTTP preflight checker using a local mock server."""

from __future__ import annotations

import base64
import json
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from x402_preflight.checker import check_endpoint
from x402_preflight.parser import classify_network, is_valid_solana_pubkey, validate_pay_to

EVM_PAY_TO = "0x97909C29c73F373DB97219b523137895E58bEBb9"
BASE_USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
BSC_USDC = "0x8AC76a51cc950d9822D68b83fE1Ad97B32Cd580d"
SOL_PAY_TO = "JiqN3jgac6Ks2FBikd6Zk2svgBfQ9xFzrx7m2oduQBq"
SOL_USDC = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"
STELLAR_PAY_TO = "GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN7"
XRPL_PAY_TO = "rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe"


def _b64_json(obj: dict[str, Any]) -> str:
    return base64.b64encode(json.dumps(obj).encode("utf-8")).decode("ascii")


class _MockX402Handler(BaseHTTPRequestHandler):
    well_known_mode = "ok"

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send_json(self, status: int, body: Any, headers: dict[str, str] | None = None) -> None:
        raw = json.dumps(body).encode("utf-8") if body is not None else b""
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        if headers:
            for k, v in headers.items():
                self.send_header(k, v)
        self.end_headers()
        if raw:
            self.wfile.write(raw)

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        _ = self.rfile.read(length) if length > 0 else b""
        if self.path == "/v2-post":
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
            self._send_json(402, payload, {"PAYMENT-REQUIRED": _b64_json(payload)})
            return
        self._send_json(404, {"error": "not_found"})

    def do_GET(self) -> None:
        if self.path == "/.well-known/x402":
            if _MockX402Handler.well_known_mode == "ok":
                self._send_json(200, {"version": 1, "resources": ["/v2-both"]})
            elif _MockX402Handler.well_known_mode == "paywalled":
                self._send_json(402, {"error": "paywalled discovery"})
            else:
                self._send_json(404, {"error": "missing"})
            return

        if self.path == "/v2-both":
            payload = {
                "x402Version": 2,
                "accepts": [
                    {
                        "scheme": "exact",
                        "network": "eip155:8453",
                        "amount": "3000",
                        "asset": BASE_USDC,
                        "payTo": EVM_PAY_TO,
                    },
                    {
                        "scheme": "exact",
                        "network": "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
                        "amount": "3000",
                        "asset": SOL_USDC,
                        "payTo": SOL_PAY_TO,
                    },
                ],
            }
            self._send_json(402, payload, {"PAYMENT-REQUIRED": _b64_json(payload)})
            return

        if self.path == "/v2-header-only":
            payload = {
                "x402Version": 2,
                "accepts": [
                    {
                        "scheme": "exact",
                        "network": "eip155:8453",
                        "amount": "5000",
                        "asset": BASE_USDC,
                        "payTo": EVM_PAY_TO,
                    }
                ],
            }
            self.send_response(402)
            self.send_header("PAYMENT-REQUIRED", _b64_json(payload))
            self.send_header("Content-Length", "0")
            self.end_headers()
            return

        if self.path == "/v1-body-only":
            payload = {
                "x402Version": 1,
                "accepts": [
                    {
                        "scheme": "exact",
                        "network": "base",
                        "maxAmountRequired": "4000",
                        "asset": BASE_USDC,
                        "payTo": EVM_PAY_TO,
                    }
                ],
            }
            self._send_json(402, payload)
            return

        if self.path == "/v2-bsc-18dec":
            payload = {
                "x402Version": 2,
                "accepts": [
                    {
                        "scheme": "exact",
                        "network": "eip155:56",
                        "amount": "20000000000000000",
                        "asset": BSC_USDC,
                        "payTo": EVM_PAY_TO,
                    }
                ],
            }
            self._send_json(402, payload, {"PAYMENT-REQUIRED": _b64_json(payload)})
            return

        if self.path == "/v2-stellar-xrpl":
            payload = {
                "x402Version": 2,
                "accepts": [
                    {
                        "scheme": "exact",
                        "network": "stellar:pubnet",
                        "amount": "100000",
                        "asset": "USDC",
                        "payTo": STELLAR_PAY_TO,
                    },
                    {
                        "scheme": "exact",
                        "network": "xrpl:0",
                        "amount": "1000",
                        "asset": "RLUSD",
                        "payTo": XRPL_PAY_TO,
                    },
                ],
            }
            self._send_json(402, payload, {"PAYMENT-REQUIRED": _b64_json(payload)})
            return

        if self.path == "/402-unparseable":
            raw = b"Payment Required (plain text)"
            self.send_response(402)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return

        if self.path == "/402-bad-payto":
            payload = {
                "x402Version": 2,
                "accepts": [
                    {
                        "scheme": "exact",
                        "network": "eip155:8453",
                        "amount": "3000",
                        "asset": BASE_USDC,
                        "payTo": "not-an-evm-address",
                    }
                ],
            }
            self._send_json(402, payload, {"PAYMENT-REQUIRED": _b64_json(payload)})
            return

        if self.path == "/402-bad-amount":
            payload = {
                "x402Version": 2,
                "accepts": [
                    {
                        "scheme": "exact",
                        "network": "eip155:8453",
                        "amount": "0.003",
                        "asset": BASE_USDC,
                        "payTo": EVM_PAY_TO,
                    }
                ],
            }
            self._send_json(402, payload, {"PAYMENT-REQUIRED": _b64_json(payload)})
            return

        if self.path == "/redirect-302":
            self.send_response(302)
            self.send_header("Location", "/v2-both")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return

        if self.path == "/unpaywalled-200":
            self._send_json(200, {"ok": True, "free": True})
            return

        if self.path == "/err-500":
            self._send_json(500, {"error": "internal"})
            return

        self._send_json(404, {"error": "not_found"})


class TestParserAndChecker(unittest.TestCase):
    server: ThreadingHTTPServer
    thread: threading.Thread
    base_url: str

    @classmethod
    def setUpClass(cls) -> None:
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _MockX402Handler)
        port = cls.server.server_address[1]
        cls.base_url = f"http://127.0.0.1:{port}"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=3)

    def test_address_and_network_validators(self) -> None:
        self.assertTrue(is_valid_solana_pubkey(SOL_PAY_TO))
        self.assertFalse(is_valid_solana_pubkey("0x" + ("11" * 20)))
        self.assertFalse(is_valid_solana_pubkey("1" * 32))

        self.assertTrue(validate_pay_to(EVM_PAY_TO, "evm")[0])
        self.assertFalse(validate_pay_to("0x0000000000000000000000000000000000000000", "evm")[0])
        self.assertTrue(validate_pay_to(STELLAR_PAY_TO, "stellar")[0])
        self.assertFalse(validate_pay_to("S" + ("A" * 55), "stellar")[0])
        self.assertTrue(validate_pay_to(XRPL_PAY_TO, "xrpl")[0])
        self.assertFalse(validate_pay_to("xInvalid", "xrpl")[0])

        c_caip = classify_network("eip155:8453")
        self.assertTrue(c_caip["valid"] and c_caip["is_caip2"] and not c_caip["is_legacy"])
        c_leg = classify_network("base")
        self.assertTrue(c_leg["valid"] and c_leg["is_legacy"] and c_leg["canonical"] == "eip155:8453")

    def test_v2_header_and_body_and_header_only(self) -> None:
        _MockX402Handler.well_known_mode = "ok"
        res_both = check_endpoint(
            f"{self.base_url}/v2-both",
            max_price_usd=0.01,
            check_well_known=True,
            allow_private=True,
        )
        self.assertEqual(res_both["verdict"], "PASS")
        self.assertEqual(res_both["carrier"], "header_and_body")
        self.assertEqual(res_both["x402_version"], 2)
        self.assertEqual(res_both["accepts_summary"][0]["price_usd"], 0.003)
        self.assertTrue(res_both["well_known"]["valid"])

        res_hdr = check_endpoint(
            f"{self.base_url}/v2-header-only",
            max_price_usd=0.01,
            allow_private=True,
        )
        self.assertEqual(res_hdr["verdict"], "PASS")
        self.assertEqual(res_hdr["carrier"], "header_only")
        self.assertEqual(res_hdr["accepts_summary"][0]["price_usd"], 0.005)

    def test_v1_body_only_and_legacy_network_caution(self) -> None:
        res_v1 = check_endpoint(f"{self.base_url}/v1-body-only", allow_private=True)
        self.assertEqual(res_v1["verdict"], "CAUTION")
        self.assertEqual(res_v1["carrier"], "body_only")
        self.assertEqual(res_v1["x402_version"], 1)
        codes = {w["code"] for w in res_v1["warnings"]}
        self.assertIn("legacy_x402_v1_body_only", codes)
        self.assertIn("legacy_network_name", codes)
        self.assertEqual(res_v1["accepts_summary"][0]["price_usd"], 0.004)

    def test_6dec_vs_18dec_usdc_and_max_price_usd(self) -> None:
        # 20000000000000000 / 10^18 = $0.02 on BSC
        res_ok = check_endpoint(
            f"{self.base_url}/v2-bsc-18dec",
            max_price_usd=0.05,
            allow_private=True,
        )
        self.assertEqual(res_ok["verdict"], "PASS")
        self.assertEqual(res_ok["accepts_summary"][0]["decimals"], 18)
        self.assertEqual(res_ok["accepts_summary"][0]["price_usd"], 0.02)

        res_block = check_endpoint(
            f"{self.base_url}/v2-bsc-18dec",
            max_price_usd=0.01,
            allow_private=True,
        )
        self.assertEqual(res_block["verdict"], "BLOCK")
        self.assertEqual(res_block["reasons"][0]["code"], "price_exceeds_max_usd")

    def test_stellar_and_xrpl_accepts(self) -> None:
        res = check_endpoint(f"{self.base_url}/v2-stellar-xrpl", allow_private=True)
        self.assertEqual(res["verdict"], "PASS")
        self.assertEqual(len(res["accepts_summary"]), 2)

    def test_block_cases_3xx_200_404_500_unparseable_bad_payto_bad_amount(self) -> None:
        cases = [
            ("/redirect-302", "unfollowed_redirect", 302),
            ("/unpaywalled-200", "unpaywalled_http_200", 200),
            ("/missing-path", "unexpected_http_404", 404),
            ("/err-500", "unexpected_http_500", 500),
            ("/402-unparseable", "unparseable_402_payload", 402),
            ("/402-bad-payto", "invalid_accepts_entry_0", 402),
            ("/402-bad-amount", "invalid_accepts_entry_0", 402),
        ]
        for path, expected_code, expected_status in cases:
            with self.subTest(path=path):
                res = check_endpoint(f"{self.base_url}{path}", allow_private=True)
                self.assertEqual(res["verdict"], "BLOCK")
                self.assertEqual(res["http_status"], expected_status)
                codes = [r["code"] for r in res["reasons"]]
                self.assertIn(expected_code, codes)

    def test_well_known_paywalled_402_and_missing(self) -> None:
        _MockX402Handler.well_known_mode = "paywalled"
        res_pw = check_endpoint(
            f"{self.base_url}/v2-both",
            check_well_known=True,
            allow_private=True,
        )
        self.assertEqual(res_pw["verdict"], "CAUTION")
        self.assertTrue(res_pw["well_known"]["paywalled_402"])
        self.assertEqual(res_pw["warnings"][0]["code"], "well_known_paywalled_402")

        _MockX402Handler.well_known_mode = "missing"
        res_ms = check_endpoint(
            f"{self.base_url}/v2-both",
            check_well_known=True,
            allow_private=True,
        )
        self.assertEqual(res_ms["verdict"], "CAUTION")
        self.assertEqual(res_ms["warnings"][0]["code"], "well_known_unavailable")
        _MockX402Handler.well_known_mode = "ok"

    def test_post_method(self) -> None:
        res = check_endpoint(f"{self.base_url}/v2-post", method="POST", allow_private=True)
        self.assertEqual(res["verdict"], "PASS")
        self.assertEqual(res["method"], "POST")


if __name__ == "__main__":
    unittest.main()
