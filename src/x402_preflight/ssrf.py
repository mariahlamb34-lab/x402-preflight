"""Strict URL, DNS, IP-range SSRF guard and ephemeral tunnel detector."""

from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass
from urllib.parse import urlsplit

EPHEMERAL_TUNNEL_SUFFIXES: tuple[str, ...] = (
    ".trycloudflare.com",
    ".ngrok-free.app",
    ".ngrok.io",
    ".ngrok.app",
    ".loca.lt",
    ".serveo.net",
    ".localtunnel.me",
)

BLOCKED_HOSTNAMES: frozenset[str] = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "metadata",
        "metadata.google.internal",
        "instance-data",
    }
)

BLOCKED_HOSTNAME_SUFFIXES: tuple[str, ...] = (
    ".localhost",
    ".local",
    ".internal",
    ".home.arpa",
    ".lan",
    ".corp",
)

_RFC1918_NETS = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)
_CGNAT_NET = ipaddress.IPv4Network("100.64.0.0/10")
_LINK_LOCAL_V4 = ipaddress.IPv4Network("169.254.0.0/16")
_LOOPBACK_V4 = ipaddress.IPv4Network("127.0.0.0/8")
_UNSPECIFIED_V4 = ipaddress.IPv4Network("0.0.0.0/8")
_MULTICAST_V4 = ipaddress.IPv4Network("224.0.0.0/4")
_RESERVED_V4 = ipaddress.IPv4Network("240.0.0.0/4")
_EXTRA_NON_PUBLIC_V4 = (
    ipaddress.IPv4Network("192.0.0.0/24"),
    ipaddress.IPv4Network("192.0.2.0/24"),
    ipaddress.IPv4Network("192.88.99.0/24"),
    ipaddress.IPv4Network("198.51.100.0/24"),
    ipaddress.IPv4Network("203.0.113.0/24"),
)
_BENCHMARK_V4 = ipaddress.IPv4Network("198.18.0.0/15")

_ULA_V6 = ipaddress.IPv6Network("fc00::/7")
_LINK_LOCAL_V6 = ipaddress.IPv6Network("fe80::/10")
_MULTICAST_V6 = ipaddress.IPv6Network("ff00::/8")
_DOC_V6 = ipaddress.IPv6Network("2001:db8::/32")
_DISCARD_V6 = ipaddress.IPv6Network("100::/64")
_NAT64_V6 = ipaddress.IPv6Network("64:ff9b::/96")

_NUMERIC_HOST_RE = re.compile(r"^(?:0x[0-9a-f]+|0[0-7]+|\d+)$", re.IGNORECASE)


class SsrfBlockedError(ValueError):
    """Raised when a target URL violates SSRF or transport policy."""

    def __init__(self, code: str, message: str, target: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.target = target


@dataclass(frozen=True)
class ValidatedTarget:
    """Result of SSRF & transport validation prior to connecting."""

    url: str
    scheme: str
    host: str
    port: int
    resolved_ips: tuple[str, ...]
    is_private_target: bool
    is_cleartext_http: bool
    ephemeral_tunnel: bool


def is_ephemeral_tunnel(hostname: str) -> bool:
    """Return True if hostname belongs to a known ephemeral tunnel service."""
    host = hostname.strip().lower().rstrip(".")
    for suffix in EPHEMERAL_TUNNEL_SUFFIXES:
        bare = suffix.lstrip(".")
        if host == bare or host.endswith(suffix):
            return True
    return False


def check_ip_safety(
    ip_str: str, *, allow_private: bool = False, is_literal: bool = False
) -> tuple[bool, str | None]:
    """Validate an IPv4/IPv6 string against SSRF blocklists."""
    clean = ip_str.strip().strip("[]")
    if "%" in clean:
        return (False, "blocked_ipv6_zone_id")

    try:
        addr = ipaddress.ip_address(clean)
    except ValueError:
        return (False, "invalid_ip_literal")

    if isinstance(addr, ipaddress.IPv6Address):
        if addr.is_unspecified:
            return (False, "blocked_ipv6_unspecified")
        if addr.is_loopback:
            return (True, None) if allow_private else (False, "blocked_ipv6_loopback")
        if addr.ipv4_mapped is not None:
            return check_ip_safety(
                str(addr.ipv4_mapped), allow_private=allow_private, is_literal=is_literal
            )
        if addr.sixtofour is not None:
            ok, reason = check_ip_safety(
                str(addr.sixtofour), allow_private=allow_private, is_literal=is_literal
            )
            if not ok:
                return (False, f"blocked_ipv6_6to4_{reason}")
        if addr in _NAT64_V6:
            embedded_v4 = ipaddress.IPv4Address(int(addr) & 0xFFFFFFFF)
            ok, reason = check_ip_safety(
                str(embedded_v4), allow_private=allow_private, is_literal=is_literal
            )
            if not ok:
                return (False, f"blocked_ipv6_nat64_{reason}")
        if addr in _ULA_V6:
            return (True, None) if allow_private else (False, "blocked_ipv6_unique_local")
        if addr in _LINK_LOCAL_V6:
            return (False, "blocked_ipv6_link_local")
        if addr in _MULTICAST_V6 or addr.is_multicast:
            return (False, "blocked_ipv6_multicast")
        if addr in _DOC_V6 or addr in _DISCARD_V6 or addr.is_reserved:
            return (False, "blocked_ipv6_reserved")
        return (True, None)

    # IPv4 checks
    if addr in _UNSPECIFIED_V4 or addr.is_unspecified:
        return (False, "blocked_ipv4_unspecified")
    if addr in _LOOPBACK_V4 or addr.is_loopback:
        return (True, None) if allow_private else (False, "blocked_ipv4_loopback")
    for net in _RFC1918_NETS:
        if addr in net:
            return (True, None) if allow_private else (False, "blocked_ipv4_rfc1918_private")
    if addr in _LINK_LOCAL_V4 or addr.is_link_local:
        return (False, "blocked_ipv4_link_local")
    if addr in _CGNAT_NET:
        return (False, "blocked_ipv4_cgnat")
    if addr in _MULTICAST_V4 or addr.is_multicast:
        return (False, "blocked_ipv4_multicast")
    if addr in _RESERVED_V4 or addr.is_reserved:
        return (False, "blocked_ipv4_reserved")
    for net in _EXTRA_NON_PUBLIC_V4:
        if addr in net:
            return (False, "blocked_ipv4_non_public")
    # Note: local TUN/fake-ip DNS proxies (e.g., 198.18.0.0/15) may return
    # benchmark-range synthetic IPs during DNS lookup, whereas a literal
    # 198.18.x.x target is blocked unless allow_private=True.
    if is_literal and addr in _BENCHMARK_V4 and not allow_private:
        return (False, "blocked_ipv4_benchmarking")
    return (True, None)


def _is_ip_private_or_loopback(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str.strip().strip("[]"))
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        else:
            return addr.is_loopback or addr in _ULA_V6
    return addr in _LOOPBACK_V4 or any(addr in net for net in _RFC1918_NETS)


def resolve_and_validate_url(
    raw_url: str,
    *,
    allow_private: bool = False,
    allow_cleartext_http: bool | None = None,
) -> ValidatedTarget:
    """Validate URL scheme, hostname, DNS resolution, and SSRF policy before connecting.

    By default, cleartext ``http://`` is blocked unless ``allow_private=True``
    (or ``allow_cleartext_http=True``) is explicitly supplied for local testing.
    """
    if not isinstance(raw_url, str) or not raw_url.strip() or len(raw_url) > 2048:
        raise SsrfBlockedError(
            "invalid_url",
            "URL must be a non-empty string <= 2048 characters",
            str(raw_url),
        )

    cleaned = raw_url.strip()
    parsed = urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise SsrfBlockedError(
            "disallowed_scheme",
            f"Disallowed URL scheme '{scheme or '<none>'}'; only http:// and https:// are permitted",
            cleaned,
        )

    if parsed.username or parsed.password:
        raise SsrfBlockedError(
            "blocked_userinfo",
            "URLs containing embedded userinfo credentials are prohibited",
            cleaned,
        )

    raw_host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not raw_host:
        raise SsrfBlockedError("invalid_host", "URL hostname is empty", cleaned)

    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError as exc:
        raise SsrfBlockedError("invalid_port", f"Invalid URL port: {exc}", cleaned) from exc

    if not allow_private:
        if raw_host in BLOCKED_HOSTNAMES:
            raise SsrfBlockedError(
                "blocked_hostname",
                f"Hostname '{raw_host}' is blocked by SSRF policy",
                cleaned,
            )
        for suffix in BLOCKED_HOSTNAME_SUFFIXES:
            if raw_host.endswith(suffix):
                raise SsrfBlockedError(
                    "blocked_hostname_suffix",
                    f"Hostname '{raw_host}' matches internal suffix '{suffix}'",
                    cleaned,
                )

    if _NUMERIC_HOST_RE.match(raw_host):
        raise SsrfBlockedError(
            "blocked_numeric_host",
            f"Numeric/integer hostname '{raw_host}' is prohibited",
            cleaned,
        )

    # Check if host is an IP literal
    literal_ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
    try:
        literal_ip = ipaddress.ip_address(raw_host.strip("[]"))
    except ValueError:
        literal_ip = None

    resolved_ips: list[str] = []
    if literal_ip is not None:
        ok, reason = check_ip_safety(
            str(literal_ip), allow_private=allow_private, is_literal=True
        )
        if not ok:
            raise SsrfBlockedError(
                reason or "blocked_ip",
                f"Target IP '{literal_ip}' is blocked by SSRF policy ({reason})",
                cleaned,
            )
        resolved_ips = [str(literal_ip)]
    else:
        if "." not in raw_host and not (allow_private and raw_host == "localhost"):
            raise SsrfBlockedError(
                "blocked_dotless_host",
                f"Dotless internal hostname '{raw_host}' is prohibited",
                cleaned,
            )
        try:
            infos = socket.getaddrinfo(raw_host, port, type=socket.SOCK_STREAM)
        except socket.gaierror as exc:
            raise SsrfBlockedError(
                "dns_resolution_failed",
                f"DNS resolution failed for '{raw_host}': {exc}",
                cleaned,
            ) from exc

        seen: set[str] = set()
        for info in infos:
            sockaddr = info[4]
            if not sockaddr:
                continue
            ip_val = str(sockaddr[0]).split("%")[0]
            if ip_val not in seen:
                seen.add(ip_val)
                resolved_ips.append(ip_val)

        if not resolved_ips:
            raise SsrfBlockedError(
                "dns_resolution_failed",
                f"DNS returned zero addresses for '{raw_host}'",
                cleaned,
            )

        for ip_val in resolved_ips:
            ok, reason = check_ip_safety(
                ip_val, allow_private=allow_private, is_literal=False
            )
            if not ok:
                raise SsrfBlockedError(
                    reason or "blocked_resolved_ip",
                    f"Hostname '{raw_host}' resolved to blocked IP '{ip_val}' ({reason})",
                    cleaned,
                )

    cleartext_ok = allow_private if allow_cleartext_http is None else allow_cleartext_http
    if scheme == "http" and not cleartext_ok:
        raise SsrfBlockedError(
            "cleartext_http",
            "Cleartext http:// is unsafe for x402 payments; use https:// (or --allow-private for local mock testing)",
            cleaned,
        )

    is_priv = any(_is_ip_private_or_loopback(ip_val) for ip_val in resolved_ips)
    return ValidatedTarget(
        url=cleaned,
        scheme=scheme,
        host=raw_host,
        port=port,
        resolved_ips=tuple(resolved_ips),
        is_private_target=is_priv,
        is_cleartext_http=(scheme == "http"),
        ephemeral_tunnel=is_ephemeral_tunnel(raw_host),
    )
