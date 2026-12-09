"""Pure-stdlib RFC 8785 JSON Canonicalization Scheme (JCS)."""

from __future__ import annotations

import hashlib
import math
from typing import Any


MAX_JCS_DEPTH = 64
MAX_JCS_SAFE_INTEGER = 9_007_199_254_740_991


class JcsError(ValueError):
    """Raised when a value cannot be serialized under RFC 8785 JCS."""


def _format_es6_number(value: float) -> str:
    if not math.isfinite(value):
        raise JcsError("JSON number must be finite for RFC 8785 JCS")
    if abs(value) > MAX_JCS_SAFE_INTEGER:
        raise JcsError(
            f"JSON number magnitude exceeds RFC 8785 safe integer limit ({MAX_JCS_SAFE_INTEGER})"
        )
    if value == 0.0:
        return "0"

    negative = value < 0.0
    raw = repr(-value if negative else value)

    if "e" in raw or "E" in raw:
        mant_str, exp_str = raw.lower().split("e", 1)
        exp = int(exp_str)
    else:
        mant_str = raw
        exp = 0

    if "." in mant_str:
        int_part, frac_part = mant_str.split(".", 1)
        digits = (int_part + frac_part).lstrip("0")
        if not digits:
            return "0"
        # scientific exponent n (such that 10^n <= |x| < 10^(n+1))
        if int_part != "0":
            sci_exp = len(int_part) - 1 + exp
        else:
            leading_zeros = len(frac_part) - len(frac_part.lstrip("0"))
            sci_exp = -(leading_zeros + 1) + exp
        digits = digits.rstrip("0")
    else:
        digits = mant_str.lstrip("0")
        if not digits:
            return "0"
        sci_exp = len(digits) - 1 + exp
        digits = digits.rstrip("0")

    k = len(digits)
    n = sci_exp + 1  # RFC 8785 / ES6 Number.toString() uses n = sci_exp + 1

    if k <= n <= 21:
        formatted = digits + ("0" * (n - k))
    elif 0 < n <= 21:
        formatted = f"{digits[:n]}.{digits[n:]}"
    elif -6 < n <= 0:
        formatted = f"0.{'0' * (-n)}{digits}"
    else:
        exp_sign = "+" if sci_exp >= 0 else "-"
        exp_abs = abs(sci_exp)
        if k == 1:
            formatted = f"{digits}e{exp_sign}{exp_abs}"
        else:
            formatted = f"{digits[0]}.{digits[1:]}e{exp_sign}{exp_abs}"

    return f"-{formatted}" if negative else formatted


def _write_canonical_string(value: str) -> str:
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise JcsError("Unpaired UTF-16 surrogate is not allowed in RFC 8785 JCS") from exc

    out: list[str] = ['"']
    for ch in value:
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "\b":
            out.append("\\b")
        elif ch == "\t":
            out.append("\\t")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\f":
            out.append("\\f")
        elif ch == "\r":
            out.append("\\r")
        else:
            code = ord(ch)
            if code < 0x20:
                out.append(f"\\u{code:04x}")
            else:
                out.append(ch)
    out.append('"')
    return "".join(out)


def _utf16_sort_key(key: str) -> bytes:
    try:
        return key.encode("utf-16-be")
    except UnicodeEncodeError as exc:
        raise JcsError("Object key contains unpaired surrogate") from exc


def _write_canonical(value: Any, seen: set[int], depth: int = 0) -> str:
    if depth > MAX_JCS_DEPTH:
        raise JcsError(f"RFC 8785 JCS maximum nesting depth ({MAX_JCS_DEPTH}) exceeded")
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        if abs(value) > MAX_JCS_SAFE_INTEGER:
            raise JcsError(
                f"JSON number magnitude exceeds RFC 8785 safe integer limit ({MAX_JCS_SAFE_INTEGER})"
            )
        return str(value)
    if isinstance(value, float):
        return _format_es6_number(value)
    if isinstance(value, str):
        return _write_canonical_string(value)

    obj_id = id(value)
    if isinstance(value, list):
        if obj_id in seen:
            raise JcsError("Cyclic list reference is not allowed in RFC 8785 JCS")
        seen.add(obj_id)
        try:
            return "[" + ",".join(_write_canonical(item, seen, depth + 1) for item in value) + "]"
        finally:
            seen.remove(obj_id)

    if isinstance(value, dict):
        if obj_id in seen:
            raise JcsError("Cyclic dict reference is not allowed in RFC 8785 JCS")
        seen.add(obj_id)
        try:
            items: list[tuple[bytes, str, Any]] = []
            for k, v in value.items():
                if not isinstance(k, str):
                    raise JcsError(f"JSON object key must be str, got {type(k).__name__}")
                items.append((_utf16_sort_key(k), k, v))
            items.sort(key=lambda entry: entry[0])
            parts = [
                f"{_write_canonical_string(k)}:{_write_canonical(v, seen, depth + 1)}"
                for _, k, v in items
            ]
            return "{" + ",".join(parts) + "}"
        finally:
            seen.remove(obj_id)

    raise JcsError(f"Unsupported value type '{type(value).__name__}' in RFC 8785 JCS")


def canonicalize_jcs(value: Any) -> str:
    """Canonicalizes a Python JSON value according to RFC 8785 (JCS)."""
    try:
        return _write_canonical(value, set(), 0)
    except RecursionError as exc:
        raise JcsError("RFC 8785 JCS recursion depth exceeded") from exc


def sha256_jcs_prefixed(value: Any) -> str:
    """Returns ``sha256:<64-hex>`` over the RFC 8785 canonical JSON serialization."""
    canonical = canonicalize_jcs(value)
    return f"sha256:{hashlib.sha256(canonical.encode('utf-8')).hexdigest()}"
