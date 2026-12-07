"""Pure-Python stdlib RFC 8032 Ed25519 signature verification (and test signing helpers)."""

from __future__ import annotations

import hashlib

# Curve25519 / Ed25519 parameters per RFC 8032 Section 5.1
P: int = (1 << 255) - 19
L: int = (1 << 252) + 27742317777372353535851937790883648493
D: int = (-121665 * pow(121666, -1, P)) % P
I: int = pow(2, (P - 1) // 4, P)

Point = tuple[int, int, int, int]  # Extended twisted Edwards (X, Y, Z, T)


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * pow(D * y * y + 1, -1, P) % P
    if xx == 0:
        return 0
    x = pow(xx, (P + 3) // 8, P)
    if (x * x - xx) % P != 0:
        x = (x * I) % P
    if (x * x - xx) % P != 0:
        raise ValueError("y coordinate is not on Ed25519 curve")
    if x % 2 != 0:
        x = P - x
    return x


_BY: int = (4 * pow(5, -1, P)) % P
_BX: int = _xrecover(_BY)
B: Point = (_BX, _BY, 1, (_BX * _BY) % P)
IDENTITY: Point = (0, 1, 1, 0)


def point_add(p1: Point, p2: Point) -> Point:
    """Unified point addition on Ed25519 in extended coordinates."""
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % P
    b = ((y1 + x1) * (y2 + x2)) % P
    c = (t1 * 2 * D * t2) % P
    d = (z1 * 2 * z2) % P
    e = (b - a) % P
    f = (d - c) % P
    g = (d + c) % P
    h = (b + a) % P
    return ((e * f) % P, (g * h) % P, (f * g) % P, (e * h) % P)


def point_mul(s: int, pt: Point) -> Point:
    """Scalar multiplication s * pt in extended coordinates."""
    res: Point = IDENTITY
    cur: Point = pt
    k = s
    while k > 0:
        if k & 1:
            res = point_add(res, cur)
        cur = point_add(cur, cur)
        k >>= 1
    return res


def point_equal(p1: Point, p2: Point) -> bool:
    """Projective equality check for two extended points."""
    x1, y1, z1, _ = p1
    x2, y2, z2, _ = p2
    return (x1 * z2 - x2 * z1) % P == 0 and (y1 * z2 - y2 * z1) % P == 0


def point_encode(pt: Point) -> bytes:
    """Encode an Ed25519 point to 32 little-endian bytes."""
    x_proj, y_proj, z_proj, _ = pt
    z_inv = pow(z_proj, -1, P)
    x = (x_proj * z_inv) % P
    y = (y_proj * z_inv) % P
    encoded = y | ((x & 1) << 255)
    return encoded.to_bytes(32, "little")


def point_decode(encoded: bytes) -> Point:
    """Decode 32 bytes into an Ed25519 point, enforcing canonical y < p."""
    if len(encoded) != 32:
        raise ValueError("Ed25519 point must be exactly 32 bytes")
    val = int.from_bytes(encoded, "little")
    sign = (val >> 255) & 1
    y = val & ((1 << 255) - 1)
    if y >= P:
        raise ValueError("Non-canonical y coordinate (>= p)")

    xx = (y * y - 1) * pow(D * y * y + 1, -1, P) % P
    if xx == 0:
        if sign != 0:
            raise ValueError("Invalid negative zero x coordinate")
        x = 0
    else:
        x = pow(xx, (P + 3) // 8, P)
        if (x * x - xx) % P != 0:
            x = (x * I) % P
        if (x * x - xx) % P != 0:
            raise ValueError("Encoded point does not lie on Ed25519 curve")
        if (x & 1) != sign:
            x = P - x
    return (x, y, 1, (x * y) % P)


def public_key_from_seed(seed: bytes) -> bytes:
    """Derive 32-byte Ed25519 public key from a 32-byte secret seed (RFC 8032)."""
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be exactly 32 bytes")
    h = bytearray(hashlib.sha512(seed).digest())
    h[0] &= 248
    h[31] &= 63
    h[31] |= 64
    a = int.from_bytes(bytes(h[:32]), "little")
    return point_encode(point_mul(a, B))


def sign(seed: bytes, message: bytes) -> bytes:
    """Sign message using a 32-byte Ed25519 secret seed (RFC 8032)."""
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be exactly 32 bytes")
    h = bytearray(hashlib.sha512(seed).digest())
    h[0] &= 248
    h[31] &= 63
    h[31] |= 64
    a = int.from_bytes(bytes(h[:32]), "little")
    prefix = bytes(h[32:])
    pub = point_encode(point_mul(a, B))

    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % L
    r_pt = point_mul(r, B)
    r_bytes = point_encode(r_pt)
    k = int.from_bytes(hashlib.sha512(r_bytes + pub + message).digest(), "little") % L
    s = (r + k * a) % L
    return r_bytes + s.to_bytes(32, "little")


def verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Verify an RFC 8032 Ed25519 signature. Returns True iff valid."""
    if len(public_key) != 32 or len(signature) != 64:
        return False
    r_bytes = signature[:32]
    s_bytes = signature[32:]
    s = int.from_bytes(s_bytes, "little")
    if s >= L:
        return False

    try:
        a_pt = point_decode(public_key)
        r_pt = point_decode(r_bytes)
    except ValueError:
        return False

    k = int.from_bytes(hashlib.sha512(r_bytes + public_key + message).digest(), "little") % L
    lhs = point_mul(s, B)
    rhs = point_add(r_pt, point_mul(k, a_pt))
    return point_equal(lhs, rhs)
