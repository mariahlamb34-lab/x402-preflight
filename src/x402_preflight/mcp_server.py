"""Zero-dependency JSON-RPC 2.0 stdio MCP server for x402-preflight."""

from __future__ import annotations

import json
import sys
from typing import Any, BinaryIO

from . import __version__
from .checker import check_endpoint, fetch_json_url
from .receipt import verify_receipt

DEFAULT_PROTOCOL_VERSION = "2024-11-05"


def get_mcp_tools_schema() -> list[dict[str, Any]]:
    """Return MCP tool definitions for x402-preflight."""
    return [
        {
            "name": "x402_preflight_check",
            "description": (
                "SSRF-guarded, zero-spend pre-pay safety linter for HTTP 402 x402 endpoints. "
                "Checks DNS/IP SSRF safety, forbids unfollowed 3xx redirects, parses x402 v1/v2 "
                "(PAYMENT-REQUIRED header and/or JSON body), validates CAIP-2/legacy networks, "
                "payTo addresses (EVM/Solana/Stellar/XRPL), strict atomic integer amounts, "
                "6/18-decimal USDC normalization, optional max_price_usd budget gate, and "
                "optional /.well-known/x402 parity."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "url": {
                        "type": "string",
                        "description": "Target x402 endpoint URL (https:// required unless allow_private=true).",
                    },
                    "method": {
                        "type": "string",
                        "enum": ["GET", "POST"],
                        "description": "HTTP probe method (default 'GET').",
                    },
                    "max_price_usd": {
                        "type": "number",
                        "description": "Optional maximum allowed USD price per request.",
                    },
                    "check_well_known": {
                        "type": "boolean",
                        "description": "Also probe /.well-known/x402 for HTTP 200 valid JSON discovery.",
                    },
                    "timeout_seconds": {
                        "type": "number",
                        "description": "HTTP timeout in seconds (default 8.0).",
                    },
                    "allow_private": {
                        "type": "boolean",
                        "description": "Allow localhost/private IPs and cleartext http:// for local mock testing (default false).",
                    },
                },
                "required": ["url"],
                "additionalProperties": False,
            },
        },
        {
            "name": "x402_verify_receipt",
            "description": (
                "Verify a neonlive.receipt.v1 Ed25519 execution receipt using pure-Python "
                "RFC 8032 Ed25519 verification and canonical response_sha256 checking."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "receipt": {
                        "type": "object",
                        "description": (
                            "Signed API response JSON object containing top-level 'receipt', "
                            "or a standalone neonlive.receipt.v1 receipt object."
                        ),
                    },
                    "key_doc": {
                        "type": "object",
                        "description": "Optional key metadata object (e.g. from /.well-known/receipt-key.json).",
                    },
                    "key_url": {
                        "type": "string",
                        "description": "Optional HTTPS URL to fetch key_doc from (SSRF-guarded).",
                    },
                    "allow_private": {
                        "type": "boolean",
                        "description": "Allow private/http key_url for local mock testing (default false).",
                    },
                },
                "required": ["receipt"],
                "additionalProperties": False,
            },
        },
    ]


def _dispatch_tool_call(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    if name == "x402_preflight_check":
        url = arguments.get("url")
        if not isinstance(url, str) or not url.strip():
            raise ValueError("'url' must be a non-empty string")
        method = str(arguments.get("method") or "GET")
        max_price = arguments.get("max_price_usd")
        check_wk = bool(arguments.get("check_well_known", False))
        timeout_s = float(arguments.get("timeout_seconds", 8.0))
        allow_priv = bool(arguments.get("allow_private", False))

        res = check_endpoint(
            url,
            method=method,
            max_price_usd=float(max_price) if max_price is not None else None,
            check_well_known=check_wk,
            timeout_seconds=timeout_s,
            allow_private=allow_priv,
        )
        return {
            "content": [{"type": "text", "text": json.dumps(res, indent=2)}],
            "structuredContent": res,
            "isError": False,
        }

    if name == "x402_verify_receipt":
        receipt_obj = arguments.get("receipt")
        if not isinstance(receipt_obj, dict):
            raise ValueError("'receipt' must be a JSON object")
        key_doc = arguments.get("key_doc")
        key_url = arguments.get("key_url")
        allow_priv = bool(arguments.get("allow_private", False))
        if key_doc is None and isinstance(key_url, str) and key_url.strip():
            key_doc = fetch_json_url(key_url.strip(), allow_private=allow_priv)
        if key_doc is not None and not isinstance(key_doc, dict):
            raise ValueError("'key_doc' must be a JSON object")

        res = verify_receipt(receipt_obj, key_doc=key_doc)
        return {
            "content": [{"type": "text", "text": json.dumps(res, indent=2)}],
            "structuredContent": res,
            "isError": False,
        }

    raise KeyError(f"Unknown tool: {name}")


def handle_jsonrpc_message(msg: dict[str, Any]) -> dict[str, Any] | None:
    """Handle one JSON-RPC 2.0 request or notification."""
    if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
        return {
            "jsonrpc": "2.0",
            "id": msg.get("id") if isinstance(msg, dict) else None,
            "error": {"code": -32600, "message": "Invalid JSON-RPC 2.0 request"},
        }

    if "id" not in msg:
        return None

    req_id = msg["id"]
    method = msg.get("method")
    params = msg.get("params") or {}

    if method == "initialize":
        proto = (
            params.get("protocolVersion")
            if isinstance(params, dict) and isinstance(params.get("protocolVersion"), str)
            else DEFAULT_PROTOCOL_VERSION
        )
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": proto,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "x402-preflight", "version": __version__},
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    if method == "tools/list":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {"tools": get_mcp_tools_schema()},
        }

    if method == "tools/call":
        if not isinstance(params, dict) or not isinstance(params.get("name"), str):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Missing tool 'name' in params"},
            }
        tool_args = params.get("arguments") or {}
        if not isinstance(tool_args, dict):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Tool 'arguments' must be an object"},
            }
        try:
            res = _dispatch_tool_call(params["name"], tool_args)
            return {"jsonrpc": "2.0", "id": req_id, "result": res}
        except KeyError as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": str(exc)},
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": f"Error: {exc}"}],
                    "isError": True,
                },
            }

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def _read_message(stream: BinaryIO) -> tuple[dict[str, Any] | None, str]:
    while True:
        line = stream.readline()
        if not line:
            return (None, "eof")
        stripped = line.strip()
        if not stripped:
            continue

        if stripped.lower().startswith(b"content-length:"):
            length = int(stripped.split(b":", 1)[1].strip())
            while True:
                hdr = stream.readline()
                if not hdr or hdr in (b"\r\n", b"\n"):
                    break
            body = stream.read(length)
            return (json.loads(body.decode("utf-8")), "content-length")

        return (json.loads(stripped.decode("utf-8")), "line")


def _write_message(stream: BinaryIO, payload: dict[str, Any], framing: str) -> None:
    encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if framing == "content-length":
        header = f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii")
        stream.write(header)
        stream.write(encoded)
    else:
        stream.write(encoded + b"\n")
    stream.flush()


def serve_mcp_stdio() -> int:
    """Run the stdio JSON-RPC 2.0 MCP server loop."""
    in_stream = sys.stdin.buffer
    out_stream = sys.stdout.buffer

    while True:
        try:
            msg, framing = _read_message(in_stream)
        except json.JSONDecodeError as exc:
            err = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            }
            _write_message(out_stream, err, "line")
            continue

        if msg is None:
            return 0

        resp = handle_jsonrpc_message(msg)
        if resp is not None:
            _write_message(out_stream, resp, framing)
