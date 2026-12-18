# x402-preflight

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-mariahlamb34-lab-x402-preflight-f04f62b6/badge.svg)](https://www.tensorblock.co/mcp/servers/github-mariahlamb34-lab-x402-preflight-f04f62b6)

[![CI](https://github.com/mariahlamb34-lab/x402-preflight/actions/workflows/ci.yml/badge.svg)](https://github.com/mariahlamb34-lab/x402-preflight/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB.svg)](pyproject.toml)

**Zero-dependency x402 pre-pay safety linter, pure-Python Ed25519 receipt verifier, stdio MCP server & GitHub Action.**

---

## Why `x402-preflight` Exists

In [**M2M Atlas Empirical Field Report #003**](https://neonlive.surge.sh/atlas/report-003.html) (probing `N = 150` stratified public x402 hosts across `2,182` cataloged PayAI Bazaar domains with `$0.00` spend), **nearly half of live endpoints failed a strict pre-payment gate**:

- **`73.33%` (`110/150`)** returned `HTTP 402`, while **`28.00%` (`42/150`)** triggered a hard pre-pay **`BLOCK`** (`20` non-402 `4xx`, `12` dead-tunnel connect errors, `7` unfollowed `3xx` redirects, `1` unpaywalled `200`, `2` unparseable `402`s).
- **`20.00%` (`22/110`)** of live `HTTP 402` responses emitted **`x402Version: 2` `PAYMENT-REQUIRED` headers only** (empty or non-x402 body), breaking naive `resp.json()` clients.
- **`4.67%` (`7/150`)** triggered unfollowed `3xx` redirects (including cleartext `http://` catalog URLs).
- **`0/15` (`0.0%`)** ephemeral tunnel hosts (`trycloudflare.com`, `ngrok`, `loca.lt`) survived as live `HTTP 402`s.
- **`56.67%` (`85/150`)** served valid JSON at `/.well-known/x402`, while `5` hosts accidentally paywalled their own discovery route with `402`.
- **Cross-chain decimal hazard:** BNB Smart Chain (`eip155:56`) Binance-Peg USDC uses **18 decimals**, whereas Base/Solana/Polygon/Arbitrum USDC uses **6 decimals**—a $10^{12}$ mispricing trap for parsers that hardcode `1e6`.

`x402-preflight` gives autonomous agents, API developers, and CI pipelines a **zero-dependency, `$0.00`-spend** pre-payment guardrail, plus pure-Python **RFC 8032 Ed25519** verification for `neonlive.receipt.v1` execution receipts.

---

## Local Preflight vs. Live Remote Preflight

| Capability | Local `x402-preflight` (Free, Offline/Local) | Remote `/api/v1/preflight` (`$0.003` USDC) |
| --- | --- | --- |
| **SSRF & Transport Guard** (`http`/`https`, DNS/IP blocklist, no redirects) | Yes | Yes |
| **`x402` v1/v2 Parsing** (`PAYMENT-REQUIRED` header + JSON body, `accepts[]`) | Yes | Yes |
| **Network, `payTo`, Atomic Amount & 6/18-dec USDC Budget Gate** | Yes | Yes |
| **`/.well-known/x402` Parity Check** | Yes (`--check-well-known`) | Yes |
| **US Treasury OFAC SDN Sanctions Screening** (domains + `payTo` / wallets) | — | **Yes** |
| **Live TLS Certificate Validation & Expiry Inspection** | Standard HTTPS verify | **Detailed cert report** |
| **Attested Ed25519 Execution Receipt (`neonlive.receipt.v1`)** | Verifies receipts locally | **Mints signed receipt** |

- **Paid live API (`$0.003` USDC, Base + Solana):** `https://neonlive.appwrite.network/api/v1/preflight`
- **Free `$0` signed preview sample:** `https://neonlive.appwrite.network/api/v1/preview/preflight`
- **Public Ed25519 key discovery:** `https://neonlive.appwrite.network/.well-known/receipt-key.json`

---

## Installation

Requires **Python 3.10+** (pure Python standard library; zero runtime or build dependencies):

```bash
# Install directly from GitHub
pip install "git+https://github.com/mariahlamb34-lab/x402-preflight.git@v0.1.0"

# Or from a local checkout
git clone https://github.com/mariahlamb34-lab/x402-preflight.git
cd x402-preflight
pip install --no-build-isolation --no-deps -e .
x402-preflight --version
```

---

## CLI Usage

### 1. Pre-Pay Endpoint Check (`check`)

```bash
# Check a live x402 endpoint with discovery parity and $0.01 budget cap
x402-preflight check https://neonlive.appwrite.network/api/v1/preflight \
  --check-well-known \
  --max-price-usd 0.01 \
  --strict \
  --json
```

Exit codes:
- `0` — `PASS` (or `CAUTION` when `--strict` is not set)
- `2` — `CAUTION` when `--strict` is set
- `3` — `BLOCK` (SSRF violation, cleartext `http://`, unfollowed `3xx`, non-`402`, malformed `accepts`/`payTo`/`amount`, or price above `--max-price-usd`)
- `1` — CLI or runtime argument error

Options:
- `--method GET|POST` (default `GET`; `POST` sends `{}` with `Content-Type: application/json`)
- `--max-price-usd FLOAT` (enforces normalized USD cap across known 6-decimal and 18-decimal stablecoins)
- `--check-well-known` (probes `/.well-known/x402` without redirects; flags `402` paywalled discovery as `CAUTION`)
- `--strict` (exit `2` on `CAUTION`)
- `--timeout FLOAT` (default `8.0` seconds)
- `--allow-private` (permit localhost/private IPs and cleartext `http://` for local mock testing; defaults to `False`)
- `--json` (structured JSON report)

### 2. Verify a `neonlive.receipt.v1` Ed25519 Receipt (`verify-receipt`)

```bash
# Verify against a local public key file or live /.well-known/receipt-key.json
x402-preflight verify-receipt response.json \
  --key-url https://neonlive.appwrite.network/.well-known/receipt-key.json \
  --json

# Or pipe via stdin
cat response.json | x402-preflight verify-receipt - --key-file receipt-key.json --json
```

Exit `0` if valid, `3` if invalid or tampered.

### 3. End-to-End Free `$0` Remote Preview Verification (`remote-preview`)

```bash
x402-preflight remote-preview --json
```

Fetches `https://neonlive.appwrite.network/api/v1/preview/preflight` and `https://neonlive.appwrite.network/.well-known/receipt-key.json`, checks `response_sha256`, `key_id`, `signer_pubkey`, and verifies the RFC 8032 Ed25519 signature in pure Python (`"valid": true`).

---

## GitHub Action (`action.yml`)

Gate your own x402 API deployments in CI so broken `402` headers, accidental `3xx` redirects, invalid `payTo` addresses, or price regressions never reach production:

```yaml
name: x402 Preflight Gate

on: [push, pull_request]

jobs:
  preflight:
    runs-on: ubuntu-latest
    steps:
      - name: Lint x402 payment endpoint
        id: x402
        uses: mariahlamb34-lab/x402-preflight@v0.1.0
        with:
          url: "https://neonlive.appwrite.network/api/v1/preflight"
          max-price-usd: "0.01"
          check-well-known: "true"
          strict: "true"

      - name: Inspect verdict
        run: echo "Preflight verdict=${{ steps.x402.outputs.verdict }}"
```

---

## Stdio MCP Server (`x402-preflight mcp`)

Configure any MCP-compatible client (Claude Desktop, Cursor, OpenCodex, etc.):

```json
{
  "mcpServers": {
    "x402-preflight": {
      "command": "x402-preflight",
      "args": ["mcp"]
    }
  }
}
```

Exposed tools:
- `x402_preflight_check` (`url`, optional `method`, `max_price_usd`, `check_well_known`, `timeout_seconds`, `allow_private`)
- `x402_verify_receipt` (`receipt`, optional `key_doc` or `key_url`, `allow_private`)

---

## Python API: Pure-Python `neonlive.receipt.v1` Verification

```python
from x402_preflight.checker import check_endpoint, fetch_json_url
from x402_preflight.receipt import verify_receipt

# 1. Pre-pay lint an endpoint ($0.00 spend)
report = check_endpoint(
    "https://neonlive.appwrite.network/api/v1/preflight",
    max_price_usd=0.01,
    check_well_known=True,
)
assert report["verdict"] == "PASS"

# 2. Verify a neonlive.receipt.v1 signed response offline / with pinned key doc
preview = fetch_json_url("https://neonlive.appwrite.network/api/v1/preview/preflight")
key_doc = fetch_json_url("https://neonlive.appwrite.network/.well-known/receipt-key.json")
verification = verify_receipt(preview, key_doc=key_doc)
assert verification["valid"] is True
```

---

## License

[MIT](LICENSE)
