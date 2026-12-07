"""Command-line interface for x402-preflight."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Sequence

from . import __version__
from .checker import check_endpoint, fetch_json_url
from .mcp_server import serve_mcp_stdio
from .receipt import verify_receipt

DEFAULT_PREVIEW_URL = "https://neonlive.appwrite.network/api/v1/preview/preflight"
DEFAULT_KEY_URL = "https://neonlive.appwrite.network/.well-known/receipt-key.json"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="x402-preflight",
        description=(
            "x402-preflight — Zero-dependency x402 pre-pay safety linter, "
            "Ed25519 receipt verifier, and stdio MCP server."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"x402-preflight {__version__}",
    )

    sub = parser.add_subparsers(dest="command", required=True)

    # x402-preflight check <url>
    p_chk = sub.add_parser(
        "check",
        help="Lint and gate an HTTP 402 x402 endpoint before paying.",
    )
    p_chk.add_argument("url", help="Target x402 endpoint URL.")
    p_chk.add_argument(
        "--method",
        choices=["GET", "POST"],
        default="GET",
        help="HTTP probe method (default GET).",
    )
    p_chk.add_argument(
        "--max-price-usd",
        type=float,
        default=None,
        help="Block if normalized USDC/stablecoin price exceeds this USD cap.",
    )
    p_chk.add_argument(
        "--check-well-known",
        action="store_true",
        help="Probe /.well-known/x402 for HTTP 200 valid JSON discovery.",
    )
    p_chk.add_argument(
        "--strict",
        action="store_true",
        help="Exit 2 on CAUTION verdicts instead of 0.",
    )
    p_chk.add_argument(
        "--allow-private",
        action="store_true",
        help="Permit localhost/private IPs and cleartext http:// for local testing.",
    )
    p_chk.add_argument(
        "--timeout",
        type=float,
        default=8.0,
        help="HTTP request timeout in seconds (default 8.0).",
    )
    p_chk.add_argument("--json", action="store_true", help="Emit JSON output.")

    # x402-preflight verify-receipt <file_or_dash>
    p_ver = sub.add_parser(
        "verify-receipt",
        help="Verify a neonlive.receipt.v1 Ed25519 signed response or receipt JSON.",
    )
    p_ver.add_argument(
        "target",
        help="Path to signed JSON file, or '-' to read JSON from stdin.",
    )
    key_group = p_ver.add_mutually_exclusive_group()
    key_group.add_argument(
        "--key-file",
        default=None,
        help="Path to local receipt-key.json metadata file.",
    )
    key_group.add_argument(
        "--key-url",
        default=None,
        help="HTTPS URL to fetch receipt-key.json metadata.",
    )
    p_ver.add_argument(
        "--allow-private",
        action="store_true",
        help="Permit localhost/private IPs and cleartext http:// for --key-url.",
    )
    p_ver.add_argument(
        "--timeout",
        type=float,
        default=8.0,
        help="HTTP timeout in seconds when using --key-url (default 8.0).",
    )
    p_ver.add_argument("--json", action="store_true", help="Emit JSON output.")

    # x402-preflight remote-preview
    p_rem = sub.add_parser(
        "remote-preview",
        help="Fetch the free $0 signed preview receipt and verify its Ed25519 signature.",
    )
    p_rem.add_argument(
        "--preview-url",
        default=DEFAULT_PREVIEW_URL,
        help=f"Preview endpoint URL (default {DEFAULT_PREVIEW_URL}).",
    )
    p_rem.add_argument(
        "--key-url",
        default=DEFAULT_KEY_URL,
        help=f"Receipt public key metadata URL (default {DEFAULT_KEY_URL}).",
    )
    p_rem.add_argument(
        "--allow-private",
        action="store_true",
        help="Permit localhost/private IPs and cleartext http:// for local testing.",
    )
    p_rem.add_argument(
        "--timeout",
        type=float,
        default=8.0,
        help="HTTP timeout in seconds (default 8.0).",
    )
    p_rem.add_argument("--json", action="store_true", help="Emit JSON output.")

    # x402-preflight mcp
    sub.add_parser(
        "mcp",
        help="Run the zero-dependency JSON-RPC 2.0 stdio MCP server.",
    )

    return parser


def _verdict_exit_code(verdict: str, strict: bool) -> int:
    if verdict == "PASS":
        return 0
    if verdict == "CAUTION":
        return 2 if strict else 0
    return 3


def _load_json_input(target: str) -> dict[str, Any]:
    if target == "-":
        raw = sys.stdin.read()
    else:
        raw = Path(target).read_text(encoding="utf-8")
    parsed = json.loads(raw)
    if not isinstance(parsed, dict):
        raise ValueError("Input JSON root must be an object")
    return parsed


def _print_check_human(res: dict[str, Any]) -> None:
    print(
        f"x402-preflight [{res['verdict']}] url={res['url']} "
        f"status={res['http_status']} version={res['x402_version']} "
        f"carrier={res['carrier']} latency={res['latency_ms']}ms"
    )
    for r in res.get("reasons", []):
        print(f"  BLOCK   {r['code']}: {r['detail']}")
    for w in res.get("warnings", []):
        print(f"  CAUTION {w['code']}: {w['detail']}")
    for acc in res.get("accepts_summary", []):
        price_note = f"${acc['price_usd_str']} {acc['symbol']}" if acc.get("price_usd_str") else "unpriced"
        print(
            f"  ACCEPT[{acc['index']}] valid={acc['valid']} scheme={acc['scheme']} "
            f"network={acc['network']} payTo={acc['payTo']} "
            f"atomic={acc['amount_atomic']} ({price_note})"
        )
    wk = res.get("well_known")
    if wk is not None:
        print(
            f"  WELL-KNOWN {wk['url']}: status={wk['http_status']} valid={wk['valid']}"
        )


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "check":
            res = check_endpoint(
                args.url,
                method=args.method,
                max_price_usd=args.max_price_usd,
                check_well_known=args.check_well_known,
                timeout_seconds=args.timeout,
                allow_private=args.allow_private,
            )
            if args.json:
                print(json.dumps(res, indent=2, ensure_ascii=False))
            else:
                _print_check_human(res)
            return _verdict_exit_code(res["verdict"], strict=args.strict)

        if args.command == "verify-receipt":
            receipt_obj = _load_json_input(args.target)
            key_doc: dict[str, Any] | None = None
            if args.key_file:
                key_doc = _load_json_input(args.key_file)
            elif args.key_url:
                key_doc = fetch_json_url(
                    args.key_url,
                    timeout_seconds=args.timeout,
                    allow_private=args.allow_private,
                )

            ver = verify_receipt(receipt_obj, key_doc=key_doc)
            if args.json:
                print(json.dumps(ver, indent=2, ensure_ascii=False))
            else:
                label = "VALID" if ver["valid"] else "INVALID"
                print(
                    f"x402-preflight verify-receipt [{label}] "
                    f"schema={ver['schema']} key_id={ver['key_id']} "
                    f"endpoint={ver['endpoint']} reason={ver['reason']}"
                )
            return 0 if ver["valid"] else 3

        if args.command == "remote-preview":
            preview_doc = fetch_json_url(
                args.preview_url,
                timeout_seconds=args.timeout,
                allow_private=args.allow_private,
            )
            key_doc = fetch_json_url(
                args.key_url,
                timeout_seconds=args.timeout,
                allow_private=args.allow_private,
            )
            ver = verify_receipt(preview_doc, key_doc=key_doc)
            out = {
                "valid": ver["valid"],
                "preview_url": args.preview_url,
                "key_url": args.key_url,
                "verification": ver,
                "preview": preview_doc,
            }
            if args.json:
                print(json.dumps(out, indent=2, ensure_ascii=False))
            else:
                label = "VALID" if ver["valid"] else "INVALID"
                print(
                    f"x402-preflight remote-preview [{label}] "
                    f"verdict={preview_doc.get('verdict')} key_id={ver['key_id']} "
                    f"signer_pubkey={ver['signer_pubkey']}"
                )
            return 0 if ver["valid"] else 3

        if args.command == "mcp":
            return serve_mcp_stdio()

    except Exception as exc:
        print(f"x402-preflight error: {exc}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
