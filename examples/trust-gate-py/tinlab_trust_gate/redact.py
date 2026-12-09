"""Single-pass credential, canary, HTTP header, and URL credential scrubber."""

from __future__ import annotations

import re

SENSITIVE_HEADERS: tuple[str, ...] = (
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "payment-signature",
    "x-tinlab-key",
    "x-tinlab-admin-token",
    "x-tinlab-internal-secret",
    "x-tinlab-attest-secret",
    "x-tintrace-key",
    "x-tinplate-key",
    "x-tinsuite-key",
    "x-payment",
    "x-auth-token",
    "x-access-token",
    "api-key",
    "x-amz-security-token",
)

SENSITIVE_JSON_KEYS: tuple[str, ...] = (
    *SENSITIVE_HEADERS,
    "apikey",
    "api_key",
    "secret",
    "client_secret",
    "access_token",
    "refresh_token",
    "password",
    "privatekey",
    "private_key",
    "token",
)

SENSITIVE_QUERY_KEYS: tuple[str, ...] = (
    "api_key",
    "apikey",
    "token",
    "access_token",
    "refresh_token",
    "secret",
    "password",
    "auth",
)

_SENSITIVE_JSON_KEY_SET = frozenset(SENSITIVE_JSON_KEYS) | frozenset(("d",))
_SENSITIVE_QUERY_KEY_SET = frozenset(SENSITIVE_QUERY_KEYS)
_CANARY_PREFIXES: tuple[str, ...] = ("TINLAB_CANARY_", "TINTRACE_CANARY_")
_TOKEN_IDENT_RE = re.compile(r"[A-Za-z0-9_-]")
_URL_CREDS_RE = re.compile(r"https?://[^/\s:@?#]+:[^/\s@?#]+@")
_MAX_PEM_BODY_CHARS = 4096


def _is_ident(ch: str) -> bool:
    return bool(ch) and _TOKEN_IDENT_RE.match(ch) is not None


def _take_while(text: str, start: int, pred: object) -> int:
    idx = start
    n = len(text)
    while idx < n and pred(text[idx]):  # type: ignore[operator]
        idx += 1
    return idx


def _match_header_line(text: str, start: int) -> int | None:
    prefix = text[start : start + 48].lower()
    for hdr in SENSITIVE_HEADERS:
        if prefix.startswith(f"{hdr}:"):
            return start + len(hdr)
    return None


def _match_json_sensitive_field(text: str, quote_pos: int) -> tuple[int, int] | None:
    key_start = quote_pos + 1
    key_end = text.find('"', key_start)
    if key_end == -1:
        return None
    if text[key_start:key_end].lower() not in _SENSITIVE_JSON_KEY_SET:
        return None

    n = len(text)
    j = key_end + 1
    while j < n and text[j].isspace():
        j += 1
    if j >= n or text[j] != ":":
        return None
    j += 1
    while j < n and text[j].isspace():
        j += 1
    if j >= n or text[j] != '"':
        return None

    val_open_end = j + 1
    k = val_open_end
    while k < n:
        ch = text[k]
        if ch == "\\":
            k += 2
            continue
        if ch == '"':
            val = text[val_open_end:k]
            if (
                val.startswith("TINLAB_CANARY_")
                or val.startswith("TINTRACE_CANARY_")
                or val.startswith("[REDACTED")
            ):
                return None
            return (val_open_end, k + 1)
        k += 1
    return None


def _match_sensitive_query_param(text: str, start: int) -> tuple[int, int] | None:
    if text[start] not in ("?", "&"):
        return None
    eq_pos = text.find("=", start + 1)
    if eq_pos == -1:
        return None
    key = text[start + 1 : eq_pos]
    if key.lower() not in _SENSITIVE_QUERY_KEY_SET:
        return None
    eq_end = eq_pos + 1
    n = len(text)
    val_end = eq_end
    while val_end < n:
        ch = text[val_end]
        if ch in ("&", "#", '"', "'") or ch.isspace():
            break
        val_end += 1
    if val_end <= eq_end:
        return None
    val = text[eq_end:val_end]
    if (
        val.startswith("TINLAB_CANARY_")
        or val.startswith("TINTRACE_CANARY_")
        or val.startswith("[REDACTED")
    ):
        return None
    return (eq_end, val_end)


def _match_pem_private_key(text: str, start: int) -> int | None:
    if not text.startswith("-----BEGIN ", start):
        return None
    after = start + len("-----BEGIN ")
    close_pos = text.find("-----", after)
    if close_pos == -1 or close_pos - after > 64:
        return None
    header_end = close_pos + 5
    header_line = text[start:header_end]
    if "\n" in header_line or (
        "PRIVATE KEY-----" not in header_line and "PGP PRIVATE KEY BLOCK-----" not in header_line
    ):
        return None
    footer = header_line.replace("-----BEGIN ", "-----END ", 1)
    footer_pos = text.find(footer, header_end)
    if footer_pos != -1:
        return footer_pos + len(footer)
    return min(len(text), header_end + _MAX_PEM_BODY_CHARS)


def _match_jwt_end(text: str, start: int) -> int | None:
    total_end = _take_while(text, start, lambda ch: _is_ident(ch) or ch == ".")
    parts = text[start:total_end].split(".")
    if len(parts) != 3:
        return None
    p1, p2, p3 = parts
    if p1.startswith("eyJ") and len(p1) >= 7 and p2.startswith("eyJ") and len(p2) >= 7 and p3:
        return total_end
    return None


def _match_inline_secret(text: str, start: int) -> tuple[int, str] | None:
    url_match = _URL_CREDS_RE.match(text, start)
    if url_match:
        raw_url = url_match.group(0)
        if "[REDACTED]@" not in raw_url:
            scheme = "https://" if raw_url.startswith("https://") else "http://"
            return (url_match.end(), f"{scheme}[REDACTED]@")

    if text.startswith("github_pat_", start):
        end = _take_while(text, start + len("github_pat_"), _is_ident)
        if end >= start + len("github_pat_") + 10:
            return (end, "[REDACTED_GITHUB_PAT]")

    for prefix in ("ghp_", "gho_", "ghu_", "ghs_", "ghr_"):
        if text.startswith(prefix, start):
            end = _take_while(text, start + len(prefix), _is_ident)
            if end >= start + len(prefix) + 10:
                return (end, "[REDACTED_GITHUB_TOKEN]")

    if (text.startswith("AKIA", start) or text.startswith("ASIA", start)) and len(text) >= start + 20:
        body = text[start + 4 : start + 20]
        next_ch = text[start + 20 : start + 21]
        if body.isalnum() and body.isupper() and (not next_ch or not _is_ident(next_ch)):
            return (start + 20, "[REDACTED_AWS_KEY]")

    if text.startswith("eyJ", start):
        jwt_end = _match_jwt_end(text, start)
        if jwt_end is not None:
            return (jwt_end, "[REDACTED_JWT]")

    if text.startswith("sk-", start) or text.startswith("sk_", start):
        end = _take_while(text, start + 3, _is_ident)
        if end >= start + 3 + 12:
            return (end, "[REDACTED_API_KEY]")

    for prefix in ("tl_live_", "tl_test_"):
        if text.startswith(prefix, start):
            end = _take_while(text, start + len(prefix), _is_ident)
            if end >= start + len(prefix) + 12:
                return (end, "[REDACTED_API_KEY]")

    for prefix in ("ts_live_", "ts_test_", "tp_live_"):
        if text.startswith(prefix, start):
            end = _take_while(text, start + len(prefix), _is_ident)
            if end >= start + len(prefix) + 8:
                return (end, "[REDACTED_API_KEY]")

    if text.startswith("whsec_", start):
        end = _take_while(text, start + len("whsec_"), _is_ident)
        if end >= start + len("whsec_") + 12:
            return (end, "[REDACTED_WEBHOOK_SECRET]")

    prefix_lower = text[start : start + 7].lower()
    if prefix_lower == "bearer " and len(text) > start + 7:
        j = start + 7
        while j < len(text) and text[j] == " ":
            j += 1
        end = _take_while(text, j, lambda ch: not ch.isspace() and ch not in ('"', "'"))
        if end > j:
            return (end, "Bearer [REDACTED]")

    if prefix_lower.startswith("basic ") and len(text) > start + 6:
        j = start + 6
        while j < len(text) and text[j] == " ":
            j += 1
        end = _take_while(text, j, lambda ch: not ch.isspace() and ch not in ('"', "'"))
        if end > j:
            return (end, "Basic [REDACTED]")

    return None


def redact_with_count(text: str) -> tuple[str, int]:
    """Redacts secrets/canaries in a single pass and returns ``(redacted, count)``."""
    out: list[str] = []
    count = 0
    i = 0
    n = len(text)

    while i < n:
        if i == 0 or text[i - 1] == "\n":
            header_end = _match_header_line(text, i)
            if header_end is not None:
                out.append(text[i:header_end])
                out.append(": [REDACTED]")
                i = header_end + 1
                while i < n and text[i] not in ("\r", "\n"):
                    i += 1
                count += 1
                continue

        if text[i] == '"':
            span = _match_json_sensitive_field(text, i)
            if span is not None:
                out.append(text[i : span[0]])
                out.append('[REDACTED]"')
                i = span[1]
                count += 1
                continue

        if text.startswith("[REDACTED", i):
            close_bracket = text.find("]", i)
            if close_bracket != -1 and close_bracket - i <= 48:
                out.append(text[i : close_bracket + 1])
                i = close_bracket + 1
                continue

        matched_canary = False
        for canary_prefix in _CANARY_PREFIXES:
            if text.startswith(canary_prefix, i):
                end = _take_while(text, i + len(canary_prefix), _is_ident)
                if end > i + len(canary_prefix):
                    out.append("[REDACTED_CANARY]")
                    i = end
                    count += 1
                    matched_canary = True
                    break
        if matched_canary:
            continue

        if text[i] in ("?", "&"):
            q_span = _match_sensitive_query_param(text, i)
            if q_span is not None:
                out.append(text[i : q_span[0]])
                out.append("[REDACTED]")
                i = q_span[1]
                count += 1
                continue

        if text.startswith("-----BEGIN ", i):
            pem_end = _match_pem_private_key(text, i)
            if pem_end is not None:
                out.append("[REDACTED_PEM_KEY]")
                i = pem_end
                count += 1
                continue

        at_boundary = i == 0 or not _is_ident(text[i - 1])
        if at_boundary:
            inline = _match_inline_secret(text, i)
            if inline is not None:
                out.append(inline[1])
                i = inline[0]
                count += 1
                continue

        out.append(text[i])
        i += 1

    return ("".join(out), count)


def redact_text(text: str) -> str:
    """Redacts secret tokens, headers, PEM keys, canaries, and URL credentials."""
    return redact_with_count(text)[0]


def contains_secret_or_canary(text: str) -> bool:
    """Returns True if ``text`` contains any recognized secret or canary signature."""
    return redact_with_count(text)[1] > 0
