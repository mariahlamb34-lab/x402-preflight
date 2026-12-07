"""Unit tests for pure-Python RFC 8032 Ed25519 and neonlive.receipt.v1 verification."""

from __future__ import annotations

import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from x402_preflight.ed25519 import L, public_key_from_seed, sign, verify
from x402_preflight.receipt import (
    RECEIPT_SCHEMA,
    build_receipt_canonical_message,
    compute_request_sha256,
    compute_response_sha256,
    verify_receipt,
)


class TestRFC8032Ed25519(unittest.TestCase):
    # Official RFC 8032 Section 7.1 test vectors
    VECTORS = [
        (
            "TEST 1 (empty message)",
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            b"",
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        ),
        (
            "TEST 2 (1-byte 0x72)",
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            bytes.fromhex("72"),
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
            "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        ),
        (
            "TEST 3 (2-byte 0xaf82)",
            "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
            bytes.fromhex("af82"),
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
            "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        ),
    ]

    def test_rfc8032_vectors_valid_and_tampered(self) -> None:
        for name, sk_hex, pk_hex, msg, sig_hex in self.VECTORS:
            with self.subTest(name=name):
                seed = bytes.fromhex(sk_hex)
                pub = bytes.fromhex(pk_hex)
                sig = bytes.fromhex(sig_hex)

                self.assertEqual(public_key_from_seed(seed), pub)
                self.assertEqual(sign(seed, msg), sig)
                self.assertTrue(verify(pub, msg, sig))

                # Bit-flip in signature
                bad_sig = bytearray(sig)
                bad_sig[10] ^= 0x01
                self.assertFalse(verify(pub, msg, bytes(bad_sig)))

                # Bit-flip in message
                bad_msg = msg + b"\x00"
                self.assertFalse(verify(pub, bad_msg, sig))

                # Wrong public key
                bad_pub = bytearray(pub)
                bad_pub[0] ^= 0x01
                self.assertFalse(verify(bytes(bad_pub), msg, sig))

    def test_rejects_malleable_s_ge_l_and_bad_lengths(self) -> None:
        seed = bytes.fromhex(self.VECTORS[0][1])
        pub = public_key_from_seed(seed)
        sig = sign(seed, b"hello")
        self.assertTrue(verify(pub, b"hello", sig))

        # S >= L must be rejected
        malformed_sig = sig[:32] + L.to_bytes(32, "little")
        self.assertFalse(verify(pub, b"hello", malformed_sig))
        self.assertFalse(verify(pub[:31], b"hello", sig))
        self.assertFalse(verify(pub, b"hello", sig[:63]))


class TestNeonLiveReceiptVerification(unittest.TestCase):
    def _make_signed_response(self) -> tuple[dict, dict]:
        import base64

        seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        pub = public_key_from_seed(seed)
        pub_hex = pub.hex()
        key_id = f"neonlive-ed25519-{pub_hex[:16]}"
        spki_der = bytes.fromhex("302a300506032b6570032100") + pub
        spki_b64 = base64.b64encode(spki_der).decode("ascii")

        key_doc = {
            "schema": "neonlive.receipt.key.v1",
            "algorithm": "Ed25519",
            "key_id": key_id,
            "public_key_hex": pub_hex,
            "public_key_base64": base64.b64encode(pub).decode("ascii"),
            "public_key_spki_pem": f"-----BEGIN PUBLIC KEY-----\n{spki_b64}\n-----END PUBLIC KEY-----",
        }

        payload = {
            "ok": True,
            "verdict": "PASS",
            "safe_to_pay": True,
            "risk_score": 0,
            "nested": {"b": 2, "a": 1},
        }
        req_sha = compute_request_sha256("GET", "/api/v1/preflight?url=https://example.com")
        resp_sha = compute_response_sha256(payload)
        receipt = {
            "schema": RECEIPT_SCHEMA,
            "key_id": key_id,
            "endpoint": "/api/v1/preflight",
            "timestamp": "2026-12-07T12:00:00.000Z",
            "request_sha256": req_sha,
            "response_sha256": resp_sha,
            "payment_network": "eip155:8453",
            "payment_tx": "0x" + ("ab" * 32),
            "signer_pubkey": pub_hex,
            "signature_ed25519": "",
        }
        msg = build_receipt_canonical_message(receipt)
        receipt["signature_ed25519"] = sign(seed, msg).hex()

        full = dict(payload)
        full["receipt"] = receipt
        return full, key_doc

    def test_valid_receipt_and_key_formats(self) -> None:
        full, key_doc = self._make_signed_response()
        res = verify_receipt(full, key_doc=key_doc)
        self.assertTrue(res["valid"])
        self.assertTrue(res["response_hash_matched"])
        self.assertTrue(res["key_doc_matched"])
        self.assertTrue(res["signature_valid"])

        # Base64-only key_doc
        res_b64 = verify_receipt(
            full,
            key_doc={"key_id": key_doc["key_id"], "public_key_base64": key_doc["public_key_base64"]},
        )
        self.assertTrue(res_b64["valid"])

        # PEM-only key_doc
        res_pem = verify_receipt(
            full,
            key_doc={"key_id": key_doc["key_id"], "public_key_spki_pem": key_doc["public_key_spki_pem"]},
        )
        self.assertTrue(res_pem["valid"])

        # Standalone inner receipt without wrapper
        res_inner = verify_receipt(full["receipt"], key_doc=key_doc)
        self.assertTrue(res_inner["valid"])
        self.assertFalse(res_inner["response_hash_checked"])

    def test_tamper_and_wrong_key_rejected(self) -> None:
        full, key_doc = self._make_signed_response()

        # Tamper payload body
        tampered_body = copy.deepcopy(full)
        tampered_body["risk_score"] = 99
        res1 = verify_receipt(tampered_body, key_doc=key_doc)
        self.assertFalse(res1["valid"])
        self.assertEqual(res1["reason"], "response_sha256_mismatch")

        # Tamper receipt payment_tx
        tampered_tx = copy.deepcopy(full)
        tampered_tx["receipt"]["payment_tx"] = "0x" + ("cd" * 32)
        res2 = verify_receipt(tampered_tx, key_doc=key_doc)
        self.assertFalse(res2["valid"])
        self.assertEqual(res2["reason"], "ed25519_signature_invalid")

        # Wrong public key in key_doc
        wrong_key = copy.deepcopy(key_doc)
        wrong_key["public_key_hex"] = "00" * 32
        res3 = verify_receipt(full, key_doc=wrong_key)
        self.assertFalse(res3["valid"])
        self.assertEqual(res3["reason"], "signer_pubkey_mismatch")

        # Wrong key_id in key_doc
        wrong_id = copy.deepcopy(key_doc)
        wrong_id["key_id"] = "neonlive-ed25519-0000000000000000"
        res4 = verify_receipt(full, key_doc=wrong_id)
        self.assertFalse(res4["valid"])
        self.assertEqual(res4["reason"], "key_id_mismatch")


if __name__ == "__main__":
    unittest.main()
