"""Pre-pay HTTP probe, x402 policy evaluator, and deterministic PASS/CAUTION/BLOCK verdicts."""

from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import urlsplit

from . import __version__
from .parser import parse_x402_challenge
from .ssrf import SsrfBlockedError, ValidatedTarget, resolve_and_validate_url

USER_AGENT = f"x402-preflight/{__version__}"
MAX_RESPONSE_BYTES = 2 * 1024 * 1024


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse automatic 3xx redirects so unfollowed redirects are flagged explicitly."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> None:
        return None


def _build_opener(*, bypass_proxy: bool) -> urllib.request.OpenerDirector:
    handlers: list[urllib.request.BaseHandler] = []
    if bypass_proxy:
        handlers.append(urllib.request.ProxyHandler({}))
    else:
        handlers.append(urllib.request.ProxyHandler())
    handlers.append(_NoRedirectHandler())
    return urllib.request.build_opener(*handlers)


def _fetch_no_redirects(
    target: ValidatedTarget,
    *,
    method: str = "GET",
    timeout_seconds: float = 8.0,
) -> tuple[int, dict[str, str], bytes]:
    req_method = method.upper()
    if req_method not in ("GET", "POST", "HEAD"):
        raise ValueError(f"Unsupported HTTP method: {method}")

    data = b"{}" if req_method == "POST" else None
    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "application/json, */*;q=0.8",
    }
    if req_method == "POST":
        headers["Content-Type"] = "application/json"

    req = urllib.request.Request(
        target.url,
        data=data,
        headers=headers,
        method=req_method,
    )
    opener = _build_opener(bypass_proxy=target.is_private_target)

    try:
        with opener.open(req, timeout=timeout_seconds) as resp:
            status = int(getattr(resp, "status", resp.getcode()))
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            body = resp.read(MAX_RESPONSE_BYTES)
            return (status, resp_headers, body)
    except urllib.error.HTTPError as exc:
        status = int(exc.code)
        resp_headers = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
        try:
            body = exc.read(MAX_RESPONSE_BYTES)
        except Exception:
            body = b""
        finally:
            try:
                exc.close()
            except Exception:
                pass
        return (status, resp_headers, body)


def fetch_json_url(
    url: str,
    *,
    timeout_seconds: float = 8.0,
    allow_private: bool = False,
) -> dict[str, Any]:
    """SSRF-guarded JSON GET helper (no redirects) for key discovery & preview endpoints."""
    target = resolve_and_validate_url(url, allow_private=allow_private)
    status, _, body = _fetch_no_redirects(target, method="GET", timeout_seconds=timeout_seconds)
    if status != 200:
        raise RuntimeError(f"Expected HTTP 200 from {url}, got HTTP {status}")
    parsed = json.loads(body.decode("utf-8"))
    if not isinstance(parsed, dict):
        raise RuntimeError(f"Expected JSON object from {url}")
    return parsed


def _probe_well_known(
    target: ValidatedTarget,
    *,
    timeout_seconds: float,
    allow_private: bool,
) -> dict[str, Any]:
    split = urlsplit(target.url)
    wk_scheme = "http" if (allow_private and target.scheme == "http") else "https"
    wk_url = f"{wk_scheme}://{split.netloc}/.well-known/x402"
    try:
        wk_target = resolve_and_validate_url(wk_url, allow_private=allow_private)
    except SsrfBlockedError as exc:
        return {
            "checked": True,
            "url": wk_url,
            "http_status": None,
            "valid": False,
            "paywalled_402": False,
            "error": f"{exc.code}: {exc.message}",
        }

    try:
        status, _, body = _fetch_no_redirects(
            wk_target, method="GET", timeout_seconds=timeout_seconds
        )
    except Exception as exc:
        return {
            "checked": True,
            "url": wk_url,
            "http_status": None,
            "valid": False,
            "paywalled_402": False,
            "error": str(exc),
        }

    if status == 402:
        return {
            "checked": True,
            "url": wk_url,
            "http_status": 402,
            "valid": False,
            "paywalled_402": True,
            "error": "/.well-known/x402 returned HTTP 402 (discovery anti-pattern)",
        }

    if status != 200:
        return {
            "checked": True,
            "url": wk_url,
            "http_status": status,
            "valid": False,
            "paywalled_402": False,
            "error": f"/.well-known/x402 returned HTTP {status}",
        }

    try:
        parsed = json.loads(body.decode("utf-8"))
    except Exception as exc:
        return {
            "checked": True,
            "url": wk_url,
            "http_status": 200,
            "valid": False,
            "paywalled_402": False,
            "error": f"/.well-known/x402 returned invalid JSON: {exc}",
        }

    if not isinstance(parsed, (dict, list)):
        return {
            "checked": True,
            "url": wk_url,
            "http_status": 200,
            "valid": False,
            "paywalled_402": False,
            "error": "/.well-known/x402 JSON root is not an object or array",
        }

    return {
        "checked": True,
        "url": wk_url,
        "http_status": 200,
        "valid": True,
        "paywalled_402": False,
        "error": None,
    }


def check_endpoint(
    url: str,
    *,
    method: str = "GET",
    max_price_usd: float | None = None,
    check_well_known: bool = False,
    timeout_seconds: float = 8.0,
    allow_private: bool = False,
) -> dict[str, Any]:
    """Run SSRF-safe pre-pay lint & policy gate on an x402 URL.

    Returns a structured verdict dict with ``verdict`` in
    ``{"PASS", "CAUTION", "BLOCK"}``.
    """
    t0 = time.monotonic()
    reasons: list[dict[str, str]] = []
    warnings: list[dict[str, str]] = []

    def _add_reason(code: str, detail: str) -> None:
        reasons.append({"code": code, "detail": detail})

    def _add_warning(code: str, detail: str) -> None:
        warnings.append({"code": code, "detail": detail})

    req_method = method.upper()
    if req_method not in ("GET", "POST"):
        raise ValueError(f"method must be GET or POST, got {method!r}")

    if timeout_seconds <= 0:
        raise ValueError("timeout_seconds must be > 0")

    if max_price_usd is not None and max_price_usd < 0:
        raise ValueError("max_price_usd must be >= 0")

    try:
        target = resolve_and_validate_url(url, allow_private=allow_private)
    except SsrfBlockedError as exc:
        _add_reason(exc.code, exc.message)
        latency_ms = round((time.monotonic() - t0) * 1000.0, 2)
        return {
            "verdict": "BLOCK",
            "safe_to_pay": False,
            "url": url,
            "method": req_method,
            "http_status": None,
            "x402_version": None,
            "carrier": None,
            "ephemeral_tunnel": False,
            "resolved_ips": [],
            "reasons": reasons,
            "warnings": warnings,
            "accepts_summary": [],
            "well_known": None,
            "latency_ms": latency_ms,
        }

    if target.ephemeral_tunnel:
        _add_warning(
            "ephemeral_tunnel_host",
            f"Host '{target.host}' is an ephemeral tunnel domain (0/15 survival in M2M Atlas Report #003)",
        )

    if target.is_cleartext_http and allow_private:
        # Local mock testing explicitly enabled; record informational note without blocking
        pass

    well_known_res: dict[str, Any] | None = None
    if check_well_known:
        well_known_res = _probe_well_known(
            target, timeout_seconds=timeout_seconds, allow_private=allow_private
        )
        if well_known_res["paywalled_402"]:
            _add_warning(
                "well_known_paywalled_402",
                "/.well-known/x402 returned HTTP 402 instead of HTTP 200 JSON (discovery anti-pattern)",
            )
        elif not well_known_res["valid"]:
            _add_warning(
                "well_known_unavailable",
                well_known_res.get("error") or "/.well-known/x402 did not return HTTP 200 valid JSON",
            )

    try:
        status, resp_headers, body_bytes = _fetch_no_redirects(
            target, method=req_method, timeout_seconds=timeout_seconds
        )
    except urllib.error.URLError as exc:
        reason_obj = getattr(exc, "reason", exc)
        if isinstance(reason_obj, ssl.SSLError):
            _add_reason("tls_error", f"TLS validation failed: {reason_obj}")
        else:
            _add_reason("transport_error", f"HTTP request failed: {reason_obj}")
        latency_ms = round((time.monotonic() - t0) * 1000.0, 2)
        return {
            "verdict": "BLOCK",
            "safe_to_pay": False,
            "url": target.url,
            "method": req_method,
            "http_status": None,
            "x402_version": None,
            "carrier": None,
            "ephemeral_tunnel": target.ephemeral_tunnel,
            "resolved_ips": list(target.resolved_ips),
            "reasons": reasons,
            "warnings": warnings,
            "accepts_summary": [],
            "well_known": well_known_res,
            "latency_ms": latency_ms,
        }
    except Exception as exc:
        _add_reason("transport_error", f"HTTP request failed: {exc}")
        latency_ms = round((time.monotonic() - t0) * 1000.0, 2)
        return {
            "verdict": "BLOCK",
            "safe_to_pay": False,
            "url": target.url,
            "method": req_method,
            "http_status": None,
            "x402_version": None,
            "carrier": None,
            "ephemeral_tunnel": target.ephemeral_tunnel,
            "resolved_ips": list(target.resolved_ips),
            "reasons": reasons,
            "warnings": warnings,
            "accepts_summary": [],
            "well_known": well_known_res,
            "latency_ms": latency_ms,
        }

    # Unfollowed 3xx redirect
    if 300 <= status < 400:
        loc = resp_headers.get("location", "")
        _add_reason(
            "unfollowed_redirect",
            f"Endpoint returned HTTP {status} redirect (location={loc!r}); redirects are not followed",
        )
        latency_ms = round((time.monotonic() - t0) * 1000.0, 2)
        return {
            "verdict": "BLOCK",
            "safe_to_pay": False,
            "url": target.url,
            "method": req_method,
            "http_status": status,
            "redirect_location": loc or None,
            "x402_version": None,
            "carrier": None,
            "ephemeral_tunnel": target.ephemeral_tunnel,
            "resolved_ips": list(target.resolved_ips),
            "reasons": reasons,
            "warnings": warnings,
            "accepts_summary": [],
            "well_known": well_known_res,
            "latency_ms": latency_ms,
        }

    if status != 402:
        code = "unpaywalled_http_200" if status == 200 else f"unexpected_http_{status}"
        _add_reason(code, f"Expected HTTP 402 Payment Required, got HTTP {status}")
        latency_ms = round((time.monotonic() - t0) * 1000.0, 2)
        return {
            "verdict": "BLOCK",
            "safe_to_pay": False,
            "url": target.url,
            "method": req_method,
            "http_status": status,
            "x402_version": None,
            "carrier": None,
            "ephemeral_tunnel": target.ephemeral_tunnel,
            "resolved_ips": list(target.resolved_ips),
            "reasons": reasons,
            "warnings": warnings,
            "accepts_summary": [],
            "well_known": well_known_res,
            "latency_ms": latency_ms,
        }

    parsed = parse_x402_challenge(resp_headers, body_bytes)
    carrier = parsed["carrier"]
    x402_version = parsed["x402_version"]
    accepts = parsed["accepts"]

    if carrier == "neither":
        _add_reason(
            "unparseable_402_payload",
            "HTTP 402 response carried neither a valid PAYMENT-REQUIRED header nor an x402 JSON body",
        )

    if x402_version == 2 and carrier == "body_only":
        _add_warning(
            "missing_payment_required_header",
            "x402Version=2 response omitted the base64 PAYMENT-REQUIRED header",
        )
    elif x402_version == 1 and carrier == "body_only":
        _add_warning(
            "legacy_x402_v1_body_only",
            "Endpoint uses legacy x402Version=1 body-only challenge without PAYMENT-REQUIRED header",
        )

    if parsed["has_deprecated_x_payment_required_header"] and not parsed["has_payment_required_header"]:
        _add_warning(
            "deprecated_x_payment_required_header",
            "Endpoint uses deprecated X-PAYMENT-REQUIRED header instead of PAYMENT-REQUIRED",
        )

    if not accepts:
        _add_reason("empty_accepts", "HTTP 402 challenge contains zero accepts entries")

    valid_entries = 0
    priced_entries = 0
    for acc in accepts:
        if not acc["valid"]:
            _add_reason(
                f"invalid_accepts_entry_{acc['index']}",
                f"accepts[{acc['index']}] invalid: {', '.join(acc['errors'])}",
            )
        else:
            valid_entries += 1

        for warn_code in acc["warnings"]:
            if warn_code == "legacy_network_name":
                _add_warning(
                    "legacy_network_name",
                    f"accepts[{acc['index']}] uses legacy network {acc['network']!r} instead of CAIP-2 {acc['canonical_network']!r}",
                )
            elif warn_code == "zero_atomic_amount":
                _add_warning(
                    "zero_atomic_amount",
                    f"accepts[{acc['index']}] specifies zero atomic amount",
                )

        if max_price_usd is not None and acc["price_usd"] is not None:
            priced_entries += 1
            if acc["price_usd"] > max_price_usd:
                _add_reason(
                    "price_exceeds_max_usd",
                    f"accepts[{acc['index']}] price ${acc['price_usd_str']} exceeds --max-price-usd ${max_price_usd}",
                )

    if max_price_usd is not None and valid_entries > 0 and priced_entries == 0:
        _add_warning(
            "unpriced_asset_under_budget_gate",
            "Could not normalize asset decimals to USD to evaluate --max-price-usd",
        )

    if reasons:
        verdict = "BLOCK"
    elif warnings:
        verdict = "CAUTION"
    else:
        verdict = "PASS"

    latency_ms = round((time.monotonic() - t0) * 1000.0, 2)
    return {
        "verdict": verdict,
        "safe_to_pay": verdict == "PASS",
        "url": target.url,
        "method": req_method,
        "http_status": status,
        "x402_version": x402_version,
        "carrier": carrier,
        "has_bazaar_extension": parsed["has_bazaar_extension"],
        "ephemeral_tunnel": target.ephemeral_tunnel,
        "resolved_ips": list(target.resolved_ips),
        "reasons": reasons,
        "warnings": warnings,
        "accepts_summary": accepts,
        "well_known": well_known_res,
        "latency_ms": latency_ms,
    }
