#!/usr/bin/env python3
"""Build a deterministic zero-dependency .mcpb bundle and server.json for x402-preflight."""

from __future__ import annotations

import hashlib
import json
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC_PKG = ROOT / "src" / "x402_preflight"
DIST_DIR = ROOT / "dist"

FIXED_ZIP_DT = (2026, 12, 7, 0, 0, 0)
VERSION = "0.1.0"
BUNDLE_NAME = f"x402-preflight-{VERSION}.mcpb"
GITHUB_REPO = "mariahlamb34-lab/x402-preflight"
GITHUB_REPO_ID = "1486993441"
MCP_SERVER_NAME = "sh.surge.neonlive/x402-preflight"

ENTRYPOINT_SOURCE = """#!/usr/bin/env python3
\"\"\"MCPB stdio entrypoint for x402-preflight.\"\"\"

from __future__ import annotations

import os
import sys

LIB_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib")
if LIB_DIR not in sys.path:
    sys.path.insert(0, LIB_DIR)

from x402_preflight.mcp_server import serve_mcp_stdio  # noqa: E402


def main() -> int:
    return serve_mcp_stdio()


if __name__ == "__main__":
    raise SystemExit(main())
"""


def build_manifest() -> dict:
    return {
        "manifest_version": "0.3",
        "name": "x402-preflight",
        "display_name": "x402-preflight — x402 Pre-Pay Safety Linter & Receipt Verifier",
        "version": VERSION,
        "description": (
            "Zero-dependency x402 pre-pay safety linter, pure-Python Ed25519 "
            "receipt verifier & stdio MCP server."
        ),
        "author": {
            "name": "neonlive",
            "url": "https://neonlive.surge.sh/",
        },
        "repository": {
            "type": "git",
            "url": f"https://github.com/{GITHUB_REPO}.git",
        },
        "homepage": f"https://github.com/{GITHUB_REPO}",
        "documentation": f"https://github.com/{GITHUB_REPO}#readme",
        "support": f"https://github.com/{GITHUB_REPO}/issues",
        "license": "MIT",
        "keywords": [
            "mcp",
            "x402",
            "payments",
            "usdc",
            "security",
            "preflight",
            "ed25519",
            "ai-agents",
        ],
        "server": {
            "type": "python",
            "entry_point": "server/main.py",
            "mcp_config": {
                "command": "python3",
                "args": ["${__dirname}/server/main.py"],
                "env": {
                    "PYTHONPATH": "${__dirname}/server/lib",
                },
                "platform_overrides": {
                    "win32": {
                        "command": "python",
                        "args": ["${__dirname}/server/main.py"],
                        "env": {
                            "PYTHONPATH": "${__dirname}/server/lib",
                        },
                    }
                },
            },
        },
        "tools": [
            {
                "name": "x402_preflight_check",
                "description": (
                    "SSRF-guarded, zero-spend pre-pay safety linter for HTTP 402 x402 endpoints "
                    "(v1/v2 PAYMENT-REQUIRED header & JSON body, CAIP-2/legacy networks, payTo "
                    "validation, strict atomic integer amounts, 6/18-decimal USDC normalization, "
                    "max_price_usd budget gate, and /.well-known/x402 parity)."
                ),
            },
            {
                "name": "x402_verify_receipt",
                "description": (
                    "Verify a neonlive.receipt.v1 Ed25519 execution receipt using pure-Python "
                    "RFC 8032 Ed25519 verification and canonical response_sha256 checking."
                ),
            },
        ],
        "tools_generated": False,
        "compatibility": {
            "platforms": ["darwin", "win32", "linux"],
            "runtimes": {
                "python": ">=3.10",
            },
        },
    }


def _add_zip_bytes(zf: zipfile.ZipFile, arcname: str, data: bytes, mode: int = 0o644) -> None:
    zi = zipfile.ZipInfo(filename=arcname, date_time=FIXED_ZIP_DT)
    zi.compress_type = zipfile.ZIP_DEFLATED
    zi.create_system = 3  # Unix
    zi.external_attr = (0o100000 | mode) << 16
    zf.writestr(zi, data)


def main() -> int:
    DIST_DIR.mkdir(parents=True, exist_ok=True)
    bundle_path = DIST_DIR / BUNDLE_NAME

    entries: list[tuple[str, bytes, int]] = []
    manifest_bytes = (json.dumps(build_manifest(), indent=2, ensure_ascii=False) + "\n").encode(
        "utf-8"
    )
    entries.append(("manifest.json", manifest_bytes, 0o644))
    entries.append(("server/main.py", ENTRYPOINT_SOURCE.encode("utf-8"), 0o755))
    entries.append(("LICENSE", (ROOT / "LICENSE").read_bytes(), 0o644))
    entries.append(("README.md", (ROOT / "README.md").read_bytes(), 0o644))

    for py_file in sorted(SRC_PKG.glob("*.py")):
        arc = f"server/lib/x402_preflight/{py_file.name}"
        entries.append((arc, py_file.read_bytes(), 0o644))

    entries.sort(key=lambda item: item[0])

    with zipfile.ZipFile(bundle_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for arcname, raw_bytes, mode in entries:
            _add_zip_bytes(zf, arcname, raw_bytes, mode=mode)

    sha256_hex = hashlib.sha256(bundle_path.read_bytes()).hexdigest()

    # Recompute SHA256SUMS.txt across all dist release artifacts
    sums_lines: list[str] = []
    for artifact in sorted(DIST_DIR.iterdir()):
        if artifact.is_file() and artifact.name != "SHA256SUMS.txt":
            digest = hashlib.sha256(artifact.read_bytes()).hexdigest()
            sums_lines.append(f"{digest}  {artifact.name}")
    (DIST_DIR / "SHA256SUMS.txt").write_text("\n".join(sums_lines) + "\n", encoding="utf-8")

    server_json = {
        "$schema": "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json",
        "name": MCP_SERVER_NAME,
        "title": "x402-preflight — x402 Pre-Pay Safety Linter & Receipt Verifier",
        "description": (
            "Zero-dependency x402 pre-pay safety linter, Ed25519 receipt verifier, "
            "and stdio MCP server"
        ),
        "version": VERSION,
        "websiteUrl": f"https://github.com/{GITHUB_REPO}",
        "repository": {
            "url": f"https://github.com/{GITHUB_REPO}",
            "source": "github",
            "id": GITHUB_REPO_ID,
        },
        "packages": [
            {
                "registryType": "mcpb",
                "identifier": (
                    f"https://github.com/{GITHUB_REPO}/releases/download/v{VERSION}/{BUNDLE_NAME}"
                ),
                "version": VERSION,
                "fileSha256": sha256_hex,
                "transport": {
                    "type": "stdio",
                },
            }
        ],
    }
    (ROOT / "server.json").write_text(
        json.dumps(server_json, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    print(
        json.dumps(
            {
                "bundle": str(bundle_path),
                "size_bytes": bundle_path.stat().st_size,
                "sha256": sha256_hex,
                "server_json": str(ROOT / "server.json"),
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
