"""Unit tests for SSRF protection and ephemeral tunnel detection."""

from __future__ import annotations

import socket
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from x402_preflight.ssrf import (
    SsrfBlockedError,
    check_ip_safety,
    is_ephemeral_tunnel,
    resolve_and_validate_url,
)


class TestSsrfGuard(unittest.TestCase):
    def test_blocks_non_http_schemes_and_cleartext_http(self) -> None:
        for bad in ("file:///etc/passwd", "ftp://example.com/x", "javascript:alert(1)", "example.com"):
            with self.assertRaises(SsrfBlockedError):
                resolve_and_validate_url(bad)

        with self.assertRaises(SsrfBlockedError) as ctx:
            resolve_and_validate_url("https://user:pass@8.8.8.8/pay")
        self.assertEqual(ctx.exception.code, "blocked_userinfo")

        with self.assertRaises(SsrfBlockedError) as ctx2:
            resolve_and_validate_url("http://8.8.8.8/pay", allow_private=False)
        self.assertEqual(ctx2.exception.code, "cleartext_http")

    def test_blocks_loopback_rfc1918_link_local_cgnat_multicast_reserved(self) -> None:
        blocked_ips = [
            "127.0.0.1",
            "127.255.255.254",
            "::1",
            "10.0.0.1",
            "172.16.5.4",
            "192.168.1.10",
            "fc00::1",
            "fd12:3456::1",
            "169.254.169.254",
            "fe80::1",
            "100.64.0.1",
            "100.127.255.254",
            "224.0.0.1",
            "ff02::1",
            "0.0.0.0",
            "::",
            "240.0.0.1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
        ]
        for ip in blocked_ips:
            ok, reason = check_ip_safety(ip, allow_private=False, is_literal=True)
            self.assertFalse(ok, f"Expected {ip} to be blocked")
            self.assertIsNotNone(reason)

        # Public IPs allowed
        for pub in ("8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"):
            ok, reason = check_ip_safety(pub, allow_private=False, is_literal=True)
            self.assertTrue(ok, f"Expected {pub} to be safe, got {reason}")

        # Link-local metadata stays blocked even with allow_private=True
        ok_meta, _ = check_ip_safety("169.254.169.254", allow_private=True, is_literal=True)
        self.assertFalse(ok_meta)

    def test_dns_resolution_blocks_private_and_allows_public(self) -> None:
        def fake_private_dns(host: str, port: int, type: int = 0):
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.20.30.40", port))]

        with patch("socket.getaddrinfo", side_effect=fake_private_dns):
            with self.assertRaises(SsrfBlockedError) as ctx:
                resolve_and_validate_url("https://rebind.example.com/pay")
            self.assertEqual(ctx.exception.code, "blocked_ipv4_rfc1918_private")

        def fake_public_dns(host: str, port: int, type: int = 0):
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

        with patch("socket.getaddrinfo", side_effect=fake_public_dns):
            res = resolve_and_validate_url("https://api.example.com/pay")
            self.assertEqual(res.resolved_ips, ("93.184.216.34",))
            self.assertFalse(res.ephemeral_tunnel)

    def test_ephemeral_tunnel_detection(self) -> None:
        tunnels = [
            "demo-123.trycloudflare.com",
            "abc.ngrok-free.app",
            "xyz.ngrok.io",
            "app.ngrok.app",
            "test.loca.lt",
            "node.serveo.net",
            "dev.localtunnel.me",
        ]
        for host in tunnels:
            self.assertTrue(is_ephemeral_tunnel(host), f"Expected tunnel for {host}")

        for host in ("neonlive.appwrite.network", "api.example.com", "trycloudflare.com.attacker.org"):
            self.assertFalse(is_ephemeral_tunnel(host), f"Unexpected tunnel for {host}")


if __name__ == "__main__":
    unittest.main()
