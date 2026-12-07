"""Verification for neonlive.receipt.v1 Ed25519 execution receipts."""

from __future__ import annotations

import base64
import hashlib
import json
import re
from typing import Any

from .ed25519 import verify as ed25519_verify

RECEIPT_SCHEMA = "neonlive.receipt.v1"
_ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")
_HEX_64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_HEX_128_RE = re.compile(r"^[0-9a-fA-F]{128}$")


def canonical_json_bytes(value: Any) -> bytes:
    """Serialize JSON canonically matching neonlive-x402's canonicalJsonStringify."""
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def compute_response_sha256(full_response: dict[str, Any]) -> str:
    """Compute SHA-256 hex of canonical JSON after removing top-level 'receipt'."""
    payload = {k: v for k, v in full_response.items() if k != "receipt"}
    return hashlib.sha256(canonical_json_bytes(payload)).hexdigest()


def compute_request_sha256(method: str, path_with_query: str, raw_body: bytes = b"") -> str:
    """Compute SHA-256 hex of '<UPPERCASE_METHOD> <pathname><search>\\n' + raw_body."""
    h = hashlib.sha256()
    h.update(f"{method.upper()} {path_with_query}\n".encode("utf-8"))
    if raw_body:
        h.update(raw_body)
    return h.hexdigest()


def build_receipt_canonical_message(receipt: dict[str, Any]) -> bytes:
    """Build the UTF-8 newline-delimited canonical message for neonlive.receipt.v1."""
    fields = [
        str(receipt["schema"]),
        str(receipt["endpoint"]),
        str(receipt["timestamp"]),
        str(receipt["request_sha256"]),
        str(receipt["response_sha256"]),
        str(receipt.get("payment_network") or ""),
        str(receipt.get("payment_tx") or ""),
    ]
    return "\n".join(fields).encode("utf-8")


def extract_pubkey_from_key_doc(key_doc: dict[str, Any]) -> tuple[bytes, str | None]:
    """Extract 32-byte raw Ed25519 public key and optional key_id from a key metadata doc."""
    if not isinstance(key_doc, dict):
        raise ValueError("key_doc must be a JSON object")

    key_id = key_doc.get("key_id")
    if key_id is not None and not isinstance(key_id, str):
        raise ValueError("key_doc.key_id must be a string")

    pub_hex = key_doc.get("public_key_hex")
    if isinstance(pub_hex, str) and _HEX_64_RE.match(pub_hex.strip()):
        return (bytes.fromhex(pub_hex.strip()), key_id)

    pub_b64 = key_doc.get("public_key_base64")
    if isinstance(pub_b64, str) and pub_b64.strip():
        raw = base64.b64decode(pub_b64.strip(), validate=True)
        if len(raw) == 32:
            return (raw, key_id)

    pub_pem = key_doc.get("public_key_spki_pem")
    if isinstance(pub_pem, str) and "BEGIN PUBLIC KEY" in pub_pem:
        lines = [
            ln.strip()
            for ln in pub_pem.strip().splitlines()
            if ln.strip() and not ln.strip().startswith("-----")
        ]
        der = base64.b64decode("".join(lines), validate=True)
        if len(der) == len(_ED25519_SPKI_PREFIX) + 32 and der.startswith(_ED25519_SPKI_PREFIX):
            return (der[len(_ED25519_SPKI_PREFIX) :], key_id)

    raise ValueError("key_doc does not contain a valid Ed25519 public key")


def verify_receipt(
    receipt_obj: dict[str, Any],
    key_doc: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Verify a neonlive.receipt.v1 signed response payload or standalone receipt object.

    Args:
        receipt_obj: Either a full signed API JSON response containing top-level
            ``receipt`` and payload keys, or a standalone ``neonlive.receipt.v1`` dict.
        key_doc: Optional key discovery document (e.g. from
            ``/.well-known/receipt-key.json``) pinning ``key_id`` and public key.

    Returns:
        Structured verification result dictionary with ``valid`` (bool),
        ``reason`` (str | None), and diagnostic hashes/metadata.
    """
    if not isinstance(receipt_obj, dict):
        return {
            "valid": False,
            "reason": "invalid_input_not_object",
            "schema": None,
            "key_id": None,
            "endpoint": None,
            "timestamp": None,
            "signer_pubkey": None,
            "response_hash_checked": False,
            "response_hash_matched": None,
            "key_doc_matched": None,
            "signature_valid": False,
        }

    has_wrapper = "receipt" in receipt_obj and isinstance(receipt_obj.get("receipt"), dict)
    if "receipt" in receipt_obj and not isinstance(receipt_obj.get("receipt"), dict):
        return {
            "valid": False,
            "reason": "invalid_receipt_field",
            "schema": None,
            "key_id": None,
            "endpoint": None,
            "timestamp": None,
            "signer_pubkey": None,
            "response_hash_checked": False,
            "response_hash_matched": None,
            "key_doc_matched": None,
            "signature_valid": False,
        }

    r = receipt_obj["receipt"] if has_wrapper else receipt_obj
    schema = r.get("schema")
    key_id = r.get("key_id")
    endpoint = r.get("endpoint")
    timestamp = r.get("timestamp")
    signer_pubkey = r.get("signer_pubkey")

    def _fail(
        reason: str,
        *,
        response_hash_checked: bool = False,
        response_hash_matched: bool | None = None,
        computed_response_sha256: str | None = None,
        key_doc_matched: bool | None = None,
    ) -> dict[str, Any]:
        return {
            "valid": False,
            "reason": reason,
            "schema": schema,
            "key_id": key_id,
            "endpoint": endpoint,
            "timestamp": timestamp,
            "signer_pubkey": signer_pubkey,
            "computed_response_sha256": computed_response_sha256,
            "expected_response_sha256": r.get("response_sha256"),
            "response_hash_checked": response_hash_checked,
            "response_hash_matched": response_hash_matched,
            "key_doc_matched": key_doc_matched,
            "signature_valid": False,
        }

    if schema != RECEIPT_SCHEMA:
        return _fail("unsupported_receipt_schema")

    required_str_fields = (
        "endpoint",
        "timestamp",
        "request_sha256",
        "response_sha256",
        "signer_pubkey",
        "signature_ed25519",
    )
    for field in required_str_fields:
        if not isinstance(r.get(field), str) or not r[field]:
            return _fail(f"missing_or_invalid_field:{field}")

    if not _HEX_64_RE.match(r["signer_pubkey"]):
        return _fail("invalid_signer_pubkey_hex")
    if not _HEX_128_RE.match(r["signature_ed25519"]):
        return _fail("invalid_signature_ed25519_hex")
    if not _HEX_64_RE.match(r["request_sha256"]):
        return _fail("invalid_request_sha256_hex")
    if not _HEX_64_RE.match(r["response_sha256"]):
        return _fail("invalid_response_sha256_hex")

    key_doc_matched: bool | None = None
    expected_pub_bytes = bytes.fromhex(r["signer_pubkey"])
    if key_doc is not None:
        try:
            doc_pub_bytes, doc_key_id = extract_pubkey_from_key_doc(key_doc)
        except ValueError as exc:
            return _fail(f"invalid_key_doc:{exc}", key_doc_matched=False)

        if doc_key_id is not None and r.get("key_id") != doc_key_id:
            return _fail("key_id_mismatch", key_doc_matched=False)
        if doc_pub_bytes != expected_pub_bytes:
            return _fail("signer_pubkey_mismatch", key_doc_matched=False)
        key_doc_matched = True

    response_hash_checked = False
    response_hash_matched: bool | None = None
    computed_resp_sha256: str | None = None
    if has_wrapper:
        response_hash_checked = True
        computed_resp_sha256 = compute_response_sha256(receipt_obj)
        if computed_resp_sha256 != r["response_sha256"].lower():
            return _fail(
                "response_sha256_mismatch",
                response_hash_checked=True,
                response_hash_matched=False,
                computed_response_sha256=computed_resp_sha256,
                key_doc_matched=key_doc_matched,
            )
        response_hash_matched = True

    canonical_msg = build_receipt_canonical_message(r)
    sig_bytes = bytes.fromhex(r["signature_ed25519"])
    sig_ok = ed25519_verify(expected_pub_bytes, canonical_msg, sig_bytes)
    if not sig_ok:
        return _fail(
            "ed25519_signature_invalid",
            response_hash_checked=response_hash_checked,
            response_hash_matched=response_hash_matched,
            computed_response_sha256=computed_resp_sha256,
            key_doc_matched=key_doc_matched,
        )

    return {
        "valid": True,
        "reason": None,
        "schema": schema,
        "key_id": key_id,
        "endpoint": endpoint,
        "timestamp": timestamp,
        "signer_pubkey": r["signer_pubkey"].lower(),
        "computed_response_sha256": computed_resp_sha256,
        "expected_response_sha256": r["response_sha256"].lower(),
        "response_hash_checked": response_hash_checked,
        "response_hash_matched": response_hash_matched,
        "key_doc_matched": key_doc_matched,
        "signature_valid": True,
    }
