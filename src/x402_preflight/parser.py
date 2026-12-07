"""x402 v1/v2 challenge parser, address validator, and stablecoin decimal normalizer."""

from __future__ import annotations

import base64
import json
import re
from decimal import Decimal
from typing import Any

_EVM_ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_ZERO_EVM_ADDR = "0x0000000000000000000000000000000000000000"
_STELLAR_ADDR_RE = re.compile(r"^G[A-Z2-7]{55}$")
_XRPL_ADDR_RE = re.compile(r"^r[1-9A-HJ-NP-Za-km-z]{24,34}$")
_SOLANA_CHARS_RE = re.compile(r"^[1-9A-HJ-NP-Za-km-z]{32,44}$")
_CAIP2_RE = re.compile(r"^[a-z0-9]{3,8}:[-a-zA-Z0-9]{1,64}$")
_CAIP2_EVM_RE = re.compile(r"^eip155:([1-9][0-9]*)$")
_CAIP2_SOLANA_RE = re.compile(r"^solana:[1-9A-HJ-NP-Za-km-z]{16,64}$")
_CAIP2_STELLAR_RE = re.compile(r"^stellar:[a-zA-Z0-9_-]+$")
_CAIP2_XRPL_RE = re.compile(r"^xrpl:[a-zA-Z0-9_-]+$")
_ATOMIC_INT_RE = re.compile(r"^[0-9]+$")

_BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_BASE58_MAP = {ch: idx for idx, ch in enumerate(_BASE58_ALPHABET)}

LEGACY_NETWORK_MAP: dict[str, tuple[str, str]] = {
    "base": ("evm", "eip155:8453"),
    "base-mainnet": ("evm", "eip155:8453"),
    "base-sepolia": ("evm", "eip155:84532"),
    "ethereum": ("evm", "eip155:1"),
    "sepolia": ("evm", "eip155:11155111"),
    "polygon": ("evm", "eip155:137"),
    "polygon-amoy": ("evm", "eip155:80002"),
    "arbitrum": ("evm", "eip155:42161"),
    "arbitrum-sepolia": ("evm", "eip155:421614"),
    "optimism": ("evm", "eip155:10"),
    "optimism-sepolia": ("evm", "eip155:11155420"),
    "avalanche": ("evm", "eip155:43114"),
    "avalanche-fuji": ("evm", "eip155:43113"),
    "bsc": ("evm", "eip155:56"),
    "celo": ("evm", "eip155:42220"),
    "abstract": ("evm", "eip155:2741"),
    "linea": ("evm", "eip155:59144"),
    "iotex": ("evm", "eip155:4689"),
    "sei": ("evm", "eip155:1329"),
    "solana": ("solana", "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp"),
    "solana-mainnet": ("solana", "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp"),
    "solana-devnet": ("solana", "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG"),
    "solana-testnet": ("solana", "solana:4uhcVJyU9pJkvQyS88uRDiswHXSCkY3z"),
    "stellar": ("stellar", "stellar:pubnet"),
    "stellar-testnet": ("stellar", "stellar:testnet"),
    "xrpl": ("xrpl", "xrpl:0"),
    "xrpl-testnet": ("xrpl", "xrpl:1"),
}

# Exact (canonical_caip2_network, normalized_asset_address) -> (symbol, decimals)
KNOWN_STABLECOINS: dict[tuple[str, str], tuple[str, int]] = {
    ("eip155:8453", "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913"): ("USDC", 6),
    ("eip155:8453", "0xd9aaec86b65d86f6a7b5b1b0c42ffa531710b6ca"): ("USDbC", 6),
    ("eip155:84532", "0x036cbd53842c5426634e7929541ec2318f3dcf7e"): ("USDC", 6),
    ("eip155:1", "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48"): ("USDC", 6),
    ("eip155:1", "0xdac17f958d2ee523a2206206994597c13d831ec7"): ("USDT", 6),
    ("eip155:137", "0x3c499c542cef5e3811e1192ce70d8cc03d5c3359"): ("USDC", 6),
    ("eip155:137", "0x2791bca1f2de4661ed88a30c99a7a9449aa84174"): ("USDC.e", 6),
    ("eip155:42161", "0xaf88d065e77c8cc2239327c5edb3a432268e5831"): ("USDC", 6),
    ("eip155:42161", "0xff970a61a04b1ca14834a43f5de4533ebddb5cc8"): ("USDC.e", 6),
    ("eip155:10", "0x0b2c639c533813f4aa9d7837caf62653d097ff85"): ("USDC", 6),
    ("eip155:10", "0x7f5c764cbc14f9669b88837ca1490cca17c31607"): ("USDC.e", 6),
    ("eip155:43114", "0xb97ef9ef8734c71904d8002f8b6bc66dd9c48a6e"): ("USDC", 6),
    ("eip155:42220", "0xceba9300f2b948710d2653dd7b07f33a8b32118c"): ("USDC", 6),
    ("eip155:480", "0x79a02482a880bce3f13e09da970dc34db4cd24d1"): ("USDC", 6),
    ("eip155:5042", "0x3600000000000000000000000000000000000000"): ("USDC", 6),
    # BNB Smart Chain Binance-Peg USDC uses 18 decimals (Report #003 hazard)
    ("eip155:56", "0x8ac76a51cc950d9822d68b83fe1ad97b32cd580d"): ("USDC", 18),
    ("eip155:56", "0x55d398326f99059ff775485246999027b3197955"): ("USDT", 18),
    # Solana SPL USDC
    ("solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp", "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"): (
        "USDC",
        6,
    ),
    (
        "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG",
        "4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU",
    ): ("USDC", 6),
    # Stellar & XRPL RLUSD/USDC (when specified by issuer/currency string)
    ("stellar:pubnet", "USDC"): ("USDC", 7),
}

_SIX_DECIMAL_USDC_CHAINS: frozenset[str] = frozenset(
    {
        "eip155:1",
        "eip155:10",
        "eip155:137",
        "eip155:480",
        "eip155:42161",
        "eip155:42220",
        "eip155:43114",
        "eip155:5042",
        "eip155:8453",
        "eip155:84532",
        "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
        "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG",
    }
)


def decode_base58(value: str) -> bytes:
    """Decode a Base58 string into raw bytes (Bitcoin/Solana alphabet)."""
    if not value:
        raise ValueError("Empty Base58 string")
    num = 0
    for ch in value:
        digit = _BASE58_MAP.get(ch)
        if digit is None:
            raise ValueError(f"Invalid Base58 character: {ch!r}")
        num = num * 58 + digit
    raw = num.to_bytes((num.bit_length() + 7) // 8, "big") if num > 0 else b""
    leading_zeros = len(value) - len(value.lstrip("1"))
    return (b"\x00" * leading_zeros) + raw


def is_valid_solana_pubkey(value: str) -> bool:
    """Return True if value is a valid 32-byte non-zero Base58 Solana public key."""
    if not isinstance(value, str) or not _SOLANA_CHARS_RE.match(value):
        return False
    try:
        decoded = decode_base58(value)
    except ValueError:
        return False
    return len(decoded) == 32 and decoded != (b"\x00" * 32)


def classify_network(network: Any) -> dict[str, Any]:
    """Classify an x402 network field into CAIP-2 vs legacy and family."""
    if not isinstance(network, str) or not network.strip():
        return {"valid": False, "is_caip2": False, "is_legacy": False, "family": None, "canonical": None}

    net = network.strip()
    if _CAIP2_EVM_RE.match(net):
        return {"valid": True, "is_caip2": True, "is_legacy": False, "family": "evm", "canonical": net}
    if _CAIP2_SOLANA_RE.match(net):
        return {"valid": True, "is_caip2": True, "is_legacy": False, "family": "solana", "canonical": net}
    if _CAIP2_STELLAR_RE.match(net):
        return {"valid": True, "is_caip2": True, "is_legacy": False, "family": "stellar", "canonical": net}
    if _CAIP2_XRPL_RE.match(net):
        return {"valid": True, "is_caip2": True, "is_legacy": False, "family": "xrpl", "canonical": net}
    if _CAIP2_RE.match(net):
        return {"valid": True, "is_caip2": True, "is_legacy": False, "family": "other", "canonical": net}

    legacy = LEGACY_NETWORK_MAP.get(net.lower())
    if legacy is not None:
        family, canonical = legacy
        return {
            "valid": True,
            "is_caip2": False,
            "is_legacy": True,
            "family": family,
            "canonical": canonical,
        }

    return {"valid": False, "is_caip2": False, "is_legacy": False, "family": None, "canonical": None}


def validate_pay_to(pay_to: Any, family: str | None) -> tuple[bool, str | None]:
    """Validate payTo address syntax for the given network family."""
    if not isinstance(pay_to, str) or not pay_to.strip():
        return (False, "missing_pay_to")
    addr = pay_to.strip()

    if family == "evm":
        if not _EVM_ADDR_RE.match(addr):
            return (False, "invalid_evm_pay_to")
        if addr.lower() == _ZERO_EVM_ADDR:
            return (False, "zero_evm_pay_to")
        return (True, None)

    if family == "solana":
        if not is_valid_solana_pubkey(addr):
            return (False, "invalid_solana_pay_to")
        return (True, None)

    if family == "stellar":
        if not _STELLAR_ADDR_RE.match(addr):
            return (False, "invalid_stellar_pay_to")
        return (True, None)

    if family == "xrpl":
        if not _XRPL_ADDR_RE.match(addr):
            return (False, "invalid_xrpl_pay_to")
        return (True, None)

    if family == "other":
        if any(ch.isspace() for ch in addr):
            return (False, "invalid_pay_to_whitespace")
        return (True, None)

    return (False, "unknown_network_family_for_pay_to")


def parse_atomic_amount(entry: dict[str, Any]) -> tuple[bool, int | None, str | None]:
    """Strictly parse integer atomic amount / maxAmountRequired."""
    raw = entry.get("amount")
    if raw is None:
        raw = entry.get("maxAmountRequired")

    if raw is None:
        return (False, None, "missing_amount")
    if isinstance(raw, bool):
        return (False, None, "non_integer_amount_bool")
    if isinstance(raw, int):
        if raw < 0:
            return (False, None, "negative_amount")
        return (True, raw, None)
    if isinstance(raw, str):
        if not _ATOMIC_INT_RE.match(raw):
            return (False, None, "malformed_atomic_amount")
        return (True, int(raw, 10), None)
    return (False, None, "non_integer_amount")


def resolve_stablecoin_usd(
    canonical_network: str | None,
    family: str | None,
    asset: Any,
    extra: Any,
    amount_atomic: int,
) -> dict[str, Any]:
    """Normalize atomic amount to USD for known USDC/stablecoin contracts."""
    if not isinstance(asset, str) or not asset.strip() or not canonical_network:
        return {"symbol": None, "decimals": None, "price_usd": None, "price_usd_str": None}

    clean_asset = asset.strip()
    lookup_asset = clean_asset.lower() if family == "evm" else clean_asset
    match = KNOWN_STABLECOINS.get((canonical_network, lookup_asset))
    if match is None and clean_asset.upper() in ("USDC", "USDT"):
        if canonical_network == "eip155:56":
            match = (clean_asset.upper(), 18)
        elif canonical_network in _SIX_DECIMAL_USDC_CHAINS:
            match = (clean_asset.upper(), 6)

    if match is None and isinstance(extra, dict):
        extra_name = str(extra.get("name") or "").strip().lower()
        extra_sym = str(extra.get("symbol") or "").strip().lower()
        if extra_name in ("usd coin", "usdc") or extra_sym == "usdc":
            if canonical_network == "eip155:56":
                match = ("USDC", 18)
            elif canonical_network in _SIX_DECIMAL_USDC_CHAINS:
                match = ("USDC", 6)

    if match is None:
        return {"symbol": None, "decimals": None, "price_usd": None, "price_usd_str": None}

    symbol, decimals = match
    dec_usd = Decimal(amount_atomic) / (Decimal(10) ** decimals)
    norm_str = format(dec_usd.normalize(), "f")
    if "." in norm_str:
        norm_str = norm_str.rstrip("0").rstrip(".") or "0"
    return {
        "symbol": symbol,
        "decimals": decimals,
        "price_usd": float(dec_usd),
        "price_usd_str": norm_str,
    }


def decode_payment_required_header(header_value: str | None) -> dict[str, Any] | None:
    """Decode base64-encoded JSON from PAYMENT-REQUIRED header."""
    if not isinstance(header_value, str) or not header_value.strip():
        return None
    raw = header_value.strip()
    # Allow missing '=' padding gracefully while rejecting non-base64 junk
    pad_len = (-len(raw)) % 4
    padded = raw + ("=" * pad_len)
    try:
        decoded_bytes = base64.b64decode(padded, validate=True)
        parsed = json.loads(decoded_bytes.decode("utf-8"))
        return parsed if isinstance(parsed, dict) else None
    except Exception:
        return None


def _looks_like_x402_payload(obj: Any) -> bool:
    if not isinstance(obj, dict):
        return False
    return "accepts" in obj or "x402Version" in obj


def parse_x402_challenge(
    headers: dict[str, str],
    body_bytes: bytes,
) -> dict[str, Any]:
    """Parse HTTP 402 response headers and JSON body into a structured x402 challenge."""
    lowered_headers = {k.lower(): v for k, v in headers.items()}
    payment_required_raw = lowered_headers.get("payment-required")
    legacy_header_raw = lowered_headers.get("x-payment-required")

    header_obj = decode_payment_required_header(payment_required_raw)
    header_valid = _looks_like_x402_payload(header_obj)

    body_obj: dict[str, Any] | None = None
    if body_bytes:
        try:
            parsed_body = json.loads(body_bytes.decode("utf-8"))
            if isinstance(parsed_body, dict):
                body_obj = parsed_body
        except Exception:
            body_obj = None
    body_valid = _looks_like_x402_payload(body_obj)

    if header_valid and body_valid:
        carrier = "header_and_body"
    elif header_valid:
        carrier = "header_only"
    elif body_valid:
        carrier = "body_only"
    else:
        carrier = "neither"

    primary_obj = header_obj if header_valid else (body_obj if body_valid else None)
    x402_version: int | None = None
    if primary_obj is not None:
        raw_ver = primary_obj.get("x402Version")
        if isinstance(raw_ver, int) and not isinstance(raw_ver, bool):
            x402_version = raw_ver

    raw_accepts = primary_obj.get("accepts") if isinstance(primary_obj, dict) else None
    accepts_list = raw_accepts if isinstance(raw_accepts, list) else []

    parsed_accepts: list[dict[str, Any]] = []
    for idx, item in enumerate(accepts_list):
        if not isinstance(item, dict):
            parsed_accepts.append(
                {
                    "index": idx,
                    "valid": False,
                    "errors": ["accepts_entry_not_object"],
                    "warnings": [],
                    "scheme": None,
                    "network": None,
                    "canonical_network": None,
                    "network_family": None,
                    "is_legacy_network": False,
                    "asset": None,
                    "payTo": None,
                    "amount_atomic": None,
                    "symbol": None,
                    "decimals": None,
                    "price_usd": None,
                    "price_usd_str": None,
                }
            )
            continue

        entry_errors: list[str] = []
        entry_warnings: list[str] = []

        scheme = item.get("scheme")
        if not isinstance(scheme, str) or not scheme.strip():
            entry_errors.append("missing_or_empty_scheme")
            scheme_clean = None
        else:
            scheme_clean = scheme.strip()

        raw_network = item.get("network")
        net_info = classify_network(raw_network)
        if not net_info["valid"]:
            entry_errors.append("invalid_network")
        elif net_info["is_legacy"]:
            entry_warnings.append("legacy_network_name")

        pay_to = item.get("payTo")
        pay_to_ok, pay_to_err = validate_pay_to(pay_to, net_info["family"])
        if not pay_to_ok:
            entry_errors.append(pay_to_err or "invalid_pay_to")

        amt_ok, amt_int, amt_err = parse_atomic_amount(item)
        if not amt_ok:
            entry_errors.append(amt_err or "invalid_amount")
        elif amt_int == 0:
            entry_warnings.append("zero_atomic_amount")

        asset = item.get("asset")
        asset_str = asset.strip() if isinstance(asset, str) and asset.strip() else None
        extra = item.get("extra") if isinstance(item.get("extra"), dict) else None

        pricing = (
            resolve_stablecoin_usd(
                net_info["canonical"],
                net_info["family"],
                asset_str,
                extra,
                amt_int,
            )
            if amt_ok and amt_int is not None
            else {"symbol": None, "decimals": None, "price_usd": None, "price_usd_str": None}
        )

        parsed_accepts.append(
            {
                "index": idx,
                "valid": len(entry_errors) == 0,
                "errors": entry_errors,
                "warnings": entry_warnings,
                "scheme": scheme_clean,
                "network": raw_network.strip() if isinstance(raw_network, str) else raw_network,
                "canonical_network": net_info["canonical"],
                "network_family": net_info["family"],
                "is_legacy_network": net_info["is_legacy"],
                "asset": asset_str,
                "payTo": pay_to.strip() if isinstance(pay_to, str) else pay_to,
                "amount_atomic": str(amt_int) if amt_int is not None else None,
                "symbol": pricing["symbol"],
                "decimals": pricing["decimals"],
                "price_usd": pricing["price_usd"],
                "price_usd_str": pricing["price_usd_str"],
            }
        )

    extensions = primary_obj.get("extensions") if isinstance(primary_obj, dict) else None
    has_bazaar = isinstance(extensions, dict) and isinstance(extensions.get("bazaar"), dict)

    return {
        "x402_version": x402_version,
        "carrier": carrier,
        "has_payment_required_header": header_valid,
        "has_deprecated_x_payment_required_header": bool(legacy_header_raw),
        "has_json_body": body_valid,
        "has_bazaar_extension": has_bazaar,
        "accepts_count": len(parsed_accepts),
        "accepts": parsed_accepts,
        "raw_challenge": primary_obj,
    }
