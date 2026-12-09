"""Pure-stdlib RFC 8032 Ed25519 public signature verification (zero external dependencies).

Security note: Python arbitrary-precision ``int`` operations in ``_point_mul`` are not
constant-time in CPython. This module performs **public-key verification only** on public
certificates/JWKs and never handles secret scalars or private signing keys; do not reuse this
module for private-key signing in timing-sensitive production environments (prefer a constant-time
native backend such as ``cryptography`` for signing).
"""

from __future__ import annotations

import hashlib

# Field prime p = 2^255 - 19 and subgroup order L
P: int = (1 << 255) - 19
L: int = (1 << 252) + 27742317777372353535851937790883648493

# Twisted Edwards curve constant d = -121665 / 121666 mod p
D: int = (-121665 * pow(121666, P - 2, P)) % P

# Principal square root of -1 mod p: sqrt(-1) = 2^((p - 1) / 4) mod p
I_CONST: int = pow(2, (P - 1) // 4, P)

# RFC 8032 base point B (X, Y, Z, T) in extended twisted Edwards coordinates
_BY: int = (4 * pow(5, P - 2, P)) % P


def _recover_x_from_y(y: int, x_sign: int) -> int:
    u = (y * y - 1) % P
    v = (D * y * y + 1) % P
    uv7 = (u * pow(v, 7, P)) % P
    x = (u * pow(v, 3, P) * pow(uv7, (P - 5) // 8, P)) % P
    vx2 = (v * x * x) % P
    if vx2 == u:
        pass
    elif vx2 == (-u) % P:
        x = (x * I_CONST) % P
    else:
        raise ValueError("Point is not on the Ed25519 curve")
    if x == 0 and x_sign == 1:
        raise ValueError("Non-canonical zero coordinate with negative sign bit")
    if (x & 1) != x_sign:
        x = P - x
    return x


_BX: int = _recover_x_from_y(_BY, 0)
BASE_POINT: tuple[int, int, int, int] = (_BX, _BY, 1, (_BX * _BY) % P)
IDENTITY: tuple[int, int, int, int] = (0, 1, 1, 0)


def _point_add(
    p1: tuple[int, int, int, int],
    p2: tuple[int, int, int, int],
) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % P
    b = ((y1 + x1) * (y2 + x2)) % P
    c = (t1 * 2 * D * t2) % P
    d_val = (z1 * 2 * z2) % P
    e = (b - a) % P
    f = (d_val - c) % P
    g = (d_val + c) % P
    h = (b + a) % P
    return ((e * f) % P, (g * h) % P, (f * g) % P, (e * h) % P)


def _point_mul(
    point: tuple[int, int, int, int],
    scalar: int,
) -> tuple[int, int, int, int]:
    acc = IDENTITY
    cur = point
    k = scalar
    while k > 0:
        if k & 1:
            acc = _point_add(acc, cur)
        cur = _point_add(cur, cur)
        k >>= 1
    return acc


def _point_equal(
    p1: tuple[int, int, int, int],
    p2: tuple[int, int, int, int],
) -> bool:
    x1, y1, z1, _ = p1
    x2, y2, z2, _ = p2
    if z1 == 0 or z2 == 0:
        return False
    return (x1 * z2 - x2 * z1) % P == 0 and (y1 * z2 - y2 * z1) % P == 0


def _decode_point(encoded: bytes) -> tuple[int, int, int, int]:
    if len(encoded) != 32:
        raise ValueError("Ed25519 encoded point must be exactly 32 bytes")
    y = int.from_bytes(encoded, "little") & ((1 << 255) - 1)
    if y >= P:
        raise ValueError("Non-canonical Ed25519 y-coordinate >= p")
    x_sign = encoded[31] >> 7
    x = _recover_x_from_y(y, x_sign)
    return (x, y, 1, (x * y) % P)


def is_valid_ed25519_public_key(public_key_bytes: bytes) -> bool:
    """Returns True if ``public_key_bytes`` is a canonical non-small-order Ed25519 point."""
    if not isinstance(public_key_bytes, (bytes, bytearray, memoryview)):
        return False
    raw = bytes(public_key_bytes)
    if len(raw) != 32:
        return False
    try:
        point = _decode_point(raw)
    except ValueError:
        return False
    return not _point_equal(_point_mul(point, 8), IDENTITY)


def verify_ed25519(
    public_key_bytes: bytes,
    message: bytes,
    signature_bytes: bytes,
) -> bool:
    """Verifies an Ed25519 signature strictly according to RFC 8032.

    Enforces:
    - Exact 32-byte canonical public key (``y < p``, on curve, non-small-order).
    - Exact 64-byte signature with canonical scalar ``0 <= S < L`` and canonical ``R``.
    - Cofactorless strict equation ``[S]B == R + [k]A`` (matching ``ed25519-dalek::verify_strict``).
    """
    if (
        not isinstance(public_key_bytes, (bytes, bytearray, memoryview))
        or not isinstance(message, (bytes, bytearray, memoryview))
        or not isinstance(signature_bytes, (bytes, bytearray, memoryview))
    ):
        return False

    pk = bytes(public_key_bytes)
    msg = bytes(message)
    sig = bytes(signature_bytes)
    if len(pk) != 32 or len(sig) != 64:
        return False

    try:
        point_a = _decode_point(pk)
        if _point_equal(_point_mul(point_a, 8), IDENTITY):
            return False

        r_bytes = sig[:32]
        s_val = int.from_bytes(sig[32:], "little")
        if s_val >= L:
            return False

        point_r = _decode_point(r_bytes)
        if _point_equal(_point_mul(point_r, 8), IDENTITY):
            return False
    except ValueError:
        return False

    h_digest = hashlib.sha512(r_bytes + pk + msg).digest()
    k = int.from_bytes(h_digest, "little") % L

    lhs = _point_mul(BASE_POINT, s_val)
    rhs = _point_add(point_r, _point_mul(point_a, k))
    return _point_equal(lhs, rhs)
