"""Fail-closed Trust Gate for Python 3.10+ agents (stdlib only)."""

from __future__ import annotations

import ipaddress
import json
import math
import re
import time
from typing import Any, Callable, Mapping, Sequence
import urllib.error
import urllib.request
from urllib.parse import SplitResult, urlsplit

from .redact import redact_text
from .verify import (
    MAX_ATTESTATION_BYTES,
    MAX_JWKS_BYTES,
    AttestationVerificationResult,
    verify_attestation,
)

DEFAULT_WELL_KNOWN_PATH = "/.well-known/tinlab-attestation.json"
_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_BLOCKED_METADATA_HOSTS = frozenset({"169.254.169.254", "metadata.google.internal"})
_BLOCKED_SUFFIXES = (".localhost", ".local", ".internal", ".arpa", ".onion")
_BLOCKED_IPV4_NETS = (
    ipaddress.IPv4Network("0.0.0.0/8"),
    ipaddress.IPv4Network("100.64.0.0/10"),
    ipaddress.IPv4Network("192.0.0.0/24"),
    ipaddress.IPv4Network("192.0.2.0/24"),
    ipaddress.IPv4Network("192.31.196.0/24"),
    ipaddress.IPv4Network("192.52.193.0/24"),
    ipaddress.IPv4Network("192.88.99.0/24"),
    ipaddress.IPv4Network("192.175.48.0/24"),
    ipaddress.IPv4Network("198.18.0.0/15"),
    ipaddress.IPv4Network("198.51.100.0/24"),
    ipaddress.IPv4Network("203.0.113.0/24"),
)
_BLOCKED_IPV6_NETS = (
    ipaddress.IPv6Network("64:ff9b::/96"),
    ipaddress.IPv6Network("64:ff9b:1::/48"),
    ipaddress.IPv6Network("100::/64"),
    ipaddress.IPv6Network("2001::/32"),
    ipaddress.IPv6Network("2001:db8::/32"),
    ipaddress.IPv6Network("3fff::/20"),
    ipaddress.IPv6Network("fec0::/10"),
)
_IPV4_COMPAT_NET = ipaddress.IPv6Network("::/96")
_SIX_TO_FOUR_NET = ipaddress.IPv6Network("2002::/16")
_NUMERIC_LABEL_RE = re.compile(r"^(?:0x[0-9a-f]+|0[0-7]+|\d+)$", re.IGNORECASE)
_WS_CTRL_RE = re.compile(r"[\x00-\x1f\x7f\s]")


class TrustGateError(RuntimeError):
    """Raised in ``fail_closed`` mode when an origin fails attestation verification."""

    def __init__(
        self,
        code: str,
        message: str,
        origin: str,
        verification: AttestationVerificationResult | None = None,
    ) -> None:
        super().__init__(redact_text(message))
        self.code = code
        self.origin = redact_text(origin)
        self.verification = verification


def _split_origin(parsed: SplitResult) -> str:
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    host_fmt = f"[{host}]" if ":" in host else host
    port = parsed.port
    if port is None or (scheme == "https" and port == 443) or (scheme == "http" and port == 80):
        return f"{scheme}://{host_fmt}"
    return f"{scheme}://{host_fmt}:{port}"


def _is_blocked_ip_address(
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    allow_loopback: bool,
) -> bool:
    if isinstance(ip_obj, ipaddress.IPv6Address):
        if ip_obj.ipv4_mapped is not None:
            return _is_blocked_ip_address(ip_obj.ipv4_mapped, allow_loopback=allow_loopback)
        if ip_obj in _IPV4_COMPAT_NET:
            embedded = ipaddress.IPv4Address(int(ip_obj) & 0xFFFFFFFF)
            return _is_blocked_ip_address(embedded, allow_loopback=allow_loopback)
        if ip_obj in _SIX_TO_FOUR_NET:
            embedded = ipaddress.IPv4Address((int(ip_obj) >> 80) & 0xFFFFFFFF)
            return _is_blocked_ip_address(embedded, allow_loopback=False)
        if any(ip_obj in net for net in _BLOCKED_IPV6_NETS):
            return True
    elif any(ip_obj in net for net in _BLOCKED_IPV4_NETS):
        return True

    if ip_obj.is_loopback:
        return not allow_loopback
    return (
        ip_obj.is_private
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def _is_blocked_host(host: str, *, allow_loopback: bool) -> bool:
    lower = host.rstrip(".").lower()
    if not lower or _WS_CTRL_RE.search(lower) or "%" in lower:
        return True
    if lower in _BLOCKED_METADATA_HOSTS:
        return True
    if any(lower == s[1:] or lower.endswith(s) for s in _BLOCKED_SUFFIXES):
        return True
    if lower in _LOOPBACK_HOSTS:
        return not allow_loopback
    if lower.isdigit() or re.fullmatch(r"0x[0-9a-f]+", lower):
        return True
    parts = lower.split(".")
    if parts and all(_NUMERIC_LABEL_RE.fullmatch(p) for p in parts):
        if len(parts) != 4 or any(p.startswith("0x") or (len(p) > 1 and p.startswith("0")) for p in parts):
            return True

    bare = lower[1:-1] if (lower.startswith("[") and lower.endswith("]")) else lower
    try:
        ip_obj = ipaddress.ip_address(bare)
    except ValueError:
        return False
    return _is_blocked_ip_address(ip_obj, allow_loopback=allow_loopback)


def _parse_safe_target_url(raw_url: str, *, allow_insecure_http: bool) -> SplitResult:
    trimmed = raw_url.strip()
    if not trimmed or _WS_CTRL_RE.search(trimmed):
        raise TrustGateError("INVALID_URL", f"Invalid target URL: {redact_text(raw_url)}", "")
    try:
        parsed = urlsplit(trimmed)
        _ = parsed.port
    except ValueError as exc:
        raise TrustGateError("INVALID_URL", f"Invalid target URL: {redact_text(raw_url)}", "") from exc

    if not parsed.scheme or not parsed.netloc or not parsed.hostname:
        raise TrustGateError("INVALID_URL", f"Invalid target URL: {redact_text(raw_url)}", "")

    origin = _split_origin(parsed)
    if parsed.username is not None or parsed.password is not None:
        raise TrustGateError(
            "URL_CREDENTIALS_FORBIDDEN",
            f"URL must not contain embedded credentials: {redact_text(raw_url)}",
            origin,
        )

    host_lower = parsed.hostname.lower()
    loopback = host_lower in _LOOPBACK_HOSTS
    if _is_blocked_host(host_lower, allow_loopback=(allow_insecure_http and loopback)):
        raise TrustGateError(
            "BLOCKED_HOST",
            f"Refusing request to blocked or non-public host '{host_lower}'",
            origin,
        )

    scheme = parsed.scheme.lower()
    if scheme == "https":
        return parsed
    if scheme == "http" and allow_insecure_http and loopback:
        return parsed

    raise TrustGateError(
        "UNSAFE_PROTOCOL",
        f"Unsupported or insecure URL protocol '{parsed.scheme}:' for '{origin}' (HTTPS required)",
        origin,
    )


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        raise urllib.error.HTTPError(req.full_url, code, f"Redirects blocked ({code})", headers, fp)


def _read_bounded_stream(stream: Any, max_bytes: int | None) -> bytes:
    if max_bytes is None:
        return bytes(stream.read())
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = stream.read(16384)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise ValueError(f"response exceeds {max_bytes} byte limit")
        chunks.append(chunk)
    return b"".join(chunks)


def _default_urlopen_transport(
    url: str,
    *,
    method: str = "GET",
    headers: Mapping[str, str] | None = None,
    data: bytes | None = None,
    timeout: float = 10.0,
    max_bytes: int | None = None,
) -> tuple[int, dict[str, str], bytes]:
    req_headers = {"Accept": "application/json", **(headers or {})}
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    opener = urllib.request.build_opener(_NoRedirectHandler)
    try:
        with opener.open(req, timeout=timeout) as resp:
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            return int(resp.status), resp_headers, _read_bounded_stream(resp, max_bytes)
    except urllib.error.HTTPError as err:
        resp_headers = {k.lower(): v for k, v in err.headers.items()} if err.headers else {}
        return int(err.code), resp_headers, _read_bounded_stream(err, max_bytes)


def _fetch_limited_text(
    url: str,
    max_bytes: int,
    timeout: float,
    discovery_transport: Callable[..., tuple[int, Mapping[str, str], bytes | str]],
) -> str:
    if discovery_transport is _default_urlopen_transport:
        status, headers, body = _default_urlopen_transport(
            url,
            method="GET",
            headers={"Accept": "application/json"},
            data=None,
            timeout=timeout,
            max_bytes=max_bytes,
        )
    else:
        status, headers, body = discovery_transport(
            url,
            method="GET",
            headers={"Accept": "application/json"},
            data=None,
            timeout=timeout,
        )
    if status < 200 or status >= 300:
        raise ValueError(f"HTTP {status} from {url}")
    content_length = headers.get("content-length") or headers.get("Content-Length")
    if content_length and content_length.isdigit() and int(content_length) > max_bytes:
        raise ValueError(f"response from {url} exceeds {max_bytes} byte limit")
    raw_bytes = body.encode("utf-8") if isinstance(body, str) else bytes(body)
    if len(raw_bytes) > max_bytes:
        raise ValueError(f"response from {url} exceeds {max_bytes} byte limit")
    return raw_bytes.decode("utf-8")


def _classify_failure_code(res: AttestationVerificationResult) -> str:
    if res.key_revoked:
        return "KEY_REVOKED"
    if res.expired:
        return "ATTESTATION_EXPIRED"
    if res.not_yet_valid:
        return "ATTESTATION_NOT_YET_VALID"
    if not res.signature_valid:
        return "INVALID_SIGNATURE"
    return "ATTESTATION_INVALID"


def _failed_verification(origin: str, message: str) -> AttestationVerificationResult:
    return AttestationVerificationResult(
        valid=False,
        signature_valid=False,
        subject_origin=origin,
        errors=[redact_text(message)],
    )


class TrustGate:
    """Pre-flight attestation verifier and fail-closed HTTP call gate."""

    def __init__(
        self,
        *,
        jwks: str | dict[str, Any] | None = None,
        jwks_url: str | None = None,
        jwks_ttl_secs: int = 300,
        attestations: Mapping[str, str | dict[str, Any]] | None = None,
        attestation_resolver: Callable[[str], str | dict[str, Any] | None] | None = None,
        discover_well_known: bool | None = None,
        well_known_path: str = DEFAULT_WELL_KNOWN_PATH,
        discovery_transport: Callable[..., tuple[int, Mapping[str, str], bytes | str]] | None = None,
        required_issuer: str | None = None,
        required_conformance_ids: Sequence[str] | None = None,
        max_age_secs: int | None = None,
        clock_skew_secs: int = 0,
        now_unix_secs: int | Callable[[], int] | None = None,
        mode: str = "fail_closed",
        allow_insecure_http: bool = False,
        timeout_secs: float = 10.0,
        on_audit_warn: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        if mode not in ("fail_closed", "audit_only"):
            raise ValueError("mode must be 'fail_closed' or 'audit_only'")
        self._jwks = jwks
        self._jwks_url = jwks_url
        self._jwks_ttl_secs = jwks_ttl_secs
        self._attestations = dict(attestations) if attestations is not None else None
        self._attestation_resolver = attestation_resolver
        has_explicit = attestations is not None or attestation_resolver is not None
        self._discover_well_known = (not has_explicit) if discover_well_known is None else discover_well_known
        self._well_known_path = well_known_path if well_known_path.startswith("/") else f"/{well_known_path}"
        self._discovery_transport = discovery_transport or _default_urlopen_transport
        self._required_issuer = required_issuer
        self._required_conformance_ids = list(required_conformance_ids) if required_conformance_ids else None
        self._max_age_secs = max_age_secs
        self._clock_skew_secs = clock_skew_secs
        self._now_unix_secs = now_unix_secs
        self._mode = mode
        self._allow_insecure_http = allow_insecure_http
        self._timeout_secs = timeout_secs
        self._on_audit_warn = on_audit_warn
        self._cached_jwks: tuple[str, int] | None = None

    def _get_now(self) -> int:
        if callable(self._now_unix_secs):
            raw = self._now_unix_secs()
        elif self._now_unix_secs is not None:
            raw = self._now_unix_secs
        else:
            raw = time.time()
        if (
            isinstance(raw, bool)
            or not isinstance(raw, (int, float))
            or not math.isfinite(raw)
            or raw < 0
            or raw > 9007199254740991
        ):
            raise TrustGateError(
                "INVALID_CLOCK",
                "now_unix_secs must be a valid non-negative integer timestamp",
                "",
            )
        return int(raw)

    def _resolve_jwks(self) -> str | dict[str, Any]:
        if self._jwks is not None:
            return self._jwks
        if not self._jwks_url:
            raise ValueError("TrustGate requires either 'jwks' or 'jwks_url'")
        now = self._get_now()
        if self._cached_jwks is not None and now < self._cached_jwks[1]:
            return self._cached_jwks[0]
        parsed_jwks = _parse_safe_target_url(self._jwks_url, allow_insecure_http=self._allow_insecure_http)
        body = _fetch_limited_text(
            parsed_jwks.geturl(),
            MAX_JWKS_BYTES,
            self._timeout_secs,
            self._discovery_transport,
        )
        self._cached_jwks = (body, now + self._jwks_ttl_secs)
        return body

    def _lookup_static_attestation(self, origin: str) -> str | dict[str, Any] | None:
        if self._attestations is None:
            return None
        if origin in self._attestations:
            return self._attestations[origin]
        for key, val in self._attestations.items():
            try:
                parsed = urlsplit(key.strip())
                port = parsed.port
            except ValueError:
                continue
            if parsed.scheme == "https" and parsed.hostname:
                host = parsed.hostname.lower()
                host_fmt = f"[{host}]" if ":" in host else host
                norm = f"https://{host_fmt}" if port in (None, 443) else f"https://{host_fmt}:{port}"
                if norm == origin:
                    return val
        return None

    def _resolve_attestation(self, origin: str) -> str | dict[str, Any] | None:
        static_doc = self._lookup_static_attestation(origin)
        if static_doc is not None:
            return static_doc
        if self._attestation_resolver is not None:
            return self._attestation_resolver(origin)
        if self._discover_well_known:
            target = f"{origin}{self._well_known_path}"
            parsed = _parse_safe_target_url(target, allow_insecure_http=self._allow_insecure_http)
            return _fetch_limited_text(
                parsed.geturl(),
                MAX_ATTESTATION_BYTES,
                self._timeout_secs,
                self._discovery_transport,
            )
        return None

    def verify_origin(
        self,
        origin: str,
        doc: str | dict[str, Any] | None = None,
    ) -> AttestationVerificationResult:
        """Verifies the attestation for ``origin`` without throwing on verification failure."""
        try:
            parsed = _parse_safe_target_url(origin, allow_insecure_http=self._allow_insecure_http)
        except TrustGateError as exc:
            return _failed_verification(exc.origin, str(exc))
        norm_origin = _split_origin(parsed)

        try:
            jwks = self._resolve_jwks()
        except Exception as exc:  # noqa: BLE001 - fail closed on discovery errors
            return _failed_verification(norm_origin, f"failed to resolve JWKS: {exc}")

        attestation_doc = doc
        if attestation_doc is None:
            try:
                attestation_doc = self._resolve_attestation(norm_origin)
            except Exception as exc:  # noqa: BLE001 - fail closed on resolution errors
                return _failed_verification(
                    norm_origin,
                    f"failed to resolve attestation for '{norm_origin}': {exc}",
                )

        if attestation_doc is None:
            return _failed_verification(norm_origin, f"no attestation found for origin '{norm_origin}'")

        return verify_attestation(
            attestation_doc,
            jwks,
            now_unix_secs=self._get_now(),
            clock_skew_secs=self._clock_skew_secs,
            expected_origin=norm_origin,
            expected_issuer=self._required_issuer,
            max_age_secs=self._max_age_secs,
            required_conformance_ids=self._required_conformance_ids,
        )

    def assert_trusted(
        self,
        origin: str,
        doc: str | dict[str, Any] | None = None,
        *,
        url: str | None = None,
    ) -> AttestationVerificationResult:
        """Enforces attestation verification according to ``mode`` (``fail_closed`` or ``audit_only``)."""
        result = self.verify_origin(origin, doc)
        if result.valid:
            return result

        origin_label = result.subject_origin or redact_text(origin)
        code = _classify_failure_code(result)
        summary = "; ".join(result.errors) or "attestation verification failed"
        err = TrustGateError(code, f"TrustGate blocked '{origin_label}': {summary}", origin_label, result)
        if self._mode == "audit_only":
            if self._on_audit_warn is not None:
                self._on_audit_warn(
                    {
                        "origin": origin_label,
                        "url": redact_text(url) if url is not None else None,
                        "result": result,
                        "error": err,
                    }
                )
            return result
        raise err

    def call_url(
        self,
        url: str,
        *,
        method: str = "GET",
        headers: Mapping[str, str] | None = None,
        data: bytes | str | dict[str, Any] | None = None,
        timeout: float | None = None,
        transport: Callable[..., Any] | None = None,
    ) -> Any:
        """Verifies the target URL origin before invoking ``transport`` (0 calls on fail-closed reject)."""
        parsed = _parse_safe_target_url(url, allow_insecure_http=self._allow_insecure_http)
        origin = _split_origin(parsed)
        target_url = parsed.geturl()
        self.assert_trusted(origin, url=target_url)

        body_bytes: bytes | None
        req_headers = dict(headers or {})
        if isinstance(data, dict):
            body_bytes = json.dumps(data).encode("utf-8")
            req_headers.setdefault("Content-Type", "application/json")
        elif isinstance(data, str):
            body_bytes = data.encode("utf-8")
        else:
            body_bytes = data

        chosen_transport = transport or _default_urlopen_transport
        return chosen_transport(
            target_url,
            method=method,
            headers=req_headers,
            data=body_bytes,
            timeout=self._timeout_secs if timeout is None else timeout,
        )
