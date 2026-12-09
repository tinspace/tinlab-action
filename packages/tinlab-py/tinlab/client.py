"""Pure-stdlib HTTP client for the TinLab public API."""

from __future__ import annotations

import json
import math
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Sequence

from tinlab_trust_gate import AttestationVerificationResult, verify_attestation

DEFAULT_BASE_URL = "https://tinlab.dev"
DEFAULT_TIMEOUT_SECS = 30.0
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
ALLOWED_INSPECT_KINDS = frozenset({"auto", "x402", "mcp", "a2a"})
_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_USER_AGENT = "tinlab-py/0.1.0"


class TinLabApiError(Exception):
    """Error raised when a TinLab API request fails or returns an invalid payload."""

    def __init__(
        self,
        status: int,
        message: str,
        *,
        code: str | None = None,
        body: Any = None,
    ) -> None:
        super().__init__(message)
        self.status = status
        self.message = message
        self.code = code
        self.body = body


def _validate_base_url(base_url: str, *, allow_insecure_http: bool) -> str:
    if not isinstance(base_url, str) or not base_url.strip():
        raise ValueError("base_url must be a non-empty URL string")
    normalized = base_url.strip().rstrip("/")
    parsed = urllib.parse.urlparse(normalized)
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower()
    if not host or parsed.username is not None or parsed.password is not None:
        raise ValueError(f"invalid base_url: {base_url!r}")
    if scheme == "https":
        return normalized
    if scheme == "http" and (allow_insecure_http or host in _LOOPBACK_HOSTS):
        return normalized
    raise ValueError(
        "base_url must use https:// (http:// is only allowed for localhost/loopback or with allow_insecure_http=True)"
    )


def _require_non_empty(value: str, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{label} must be a non-empty string")
    return value.strip()


def _read_bounded(stream: Any, max_bytes: int) -> bytes:
    raw = stream.read(max_bytes + 1)
    if not isinstance(raw, (bytes, bytearray)):
        raise TinLabApiError(0, "Response stream did not return bytes", code="INVALID_RESPONSE")
    data = bytes(raw)
    if len(data) > max_bytes:
        raise TinLabApiError(
            0,
            f"Response exceeded maximum allowed size of {max_bytes} bytes",
            code="RESPONSE_TOO_LARGE",
        )
    return data


def _extract_error_details(raw_bytes: bytes, status: int) -> tuple[str, str | None, Any]:
    if not raw_bytes:
        return f"HTTP {status} error from TinLab API", None, None
    text = raw_bytes.decode("utf-8", errors="replace")
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        snippet = text.strip()[:300] or f"HTTP {status} error from TinLab API"
        return snippet, None, text
    if isinstance(parsed, dict):
        code_val = parsed.get("code")
        code = code_val if isinstance(code_val, str) and code_val else None
        err_val = parsed.get("error") or parsed.get("message")
        msg = err_val if isinstance(err_val, str) and err_val else f"HTTP {status} error from TinLab API"
        return msg, code, parsed
    return f"HTTP {status} error from TinLab API", None, parsed


class TinLabClient:
    """Pure-stdlib HTTP client for TinLab API endpoints and remote attestation verification."""

    def __init__(
        self,
        base_url: str = DEFAULT_BASE_URL,
        *,
        timeout: float = DEFAULT_TIMEOUT_SECS,
        allow_insecure_http: bool = False,
        opener: Any = None,
    ) -> None:
        self.base_url = _validate_base_url(base_url, allow_insecure_http=allow_insecure_http)
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("timeout must be a positive finite number")
        self.timeout = float(timeout)
        self._opener = opener

    def _open(self, request: urllib.request.Request) -> Any:
        if self._opener is None:
            return urllib.request.urlopen(request, timeout=self.timeout)
        open_fn = getattr(self._opener, "open", None)
        if callable(open_fn):
            return open_fn(request, timeout=self.timeout)
        if callable(self._opener):
            return self._opener(request, timeout=self.timeout)
        raise TypeError("opener must provide .open(request, timeout=...) or be callable")

    def _request_json(
        self,
        method: str,
        path: str,
        *,
        payload: dict[str, Any] | None = None,
    ) -> Any:
        url = f"{self.base_url}{path}"
        headers: dict[str, str] = {
            "Accept": "application/json",
            "User-Agent": _USER_AGENT,
        }
        data: bytes | None = None
        if payload is not None:
            data = json.dumps(payload, separators=(",", ":")).encode("utf-8")
            headers["Content-Type"] = "application/json"

        req = urllib.request.Request(url, data=data, headers=headers, method=method)

        try:
            with self._open(req) as resp:
                status = getattr(resp, "status", None)
                if status is None and hasattr(resp, "getcode"):
                    status = resp.getcode()
                raw = _read_bounded(resp, MAX_RESPONSE_BYTES)
                if isinstance(status, int) and not (200 <= status < 300):
                    msg, code, body = _extract_error_details(raw, status)
                    raise TinLabApiError(status, msg, code=code, body=body)
        except urllib.error.HTTPError as exc:
            try:
                err_bytes = _read_bounded(exc, MAX_RESPONSE_BYTES)
            except TinLabApiError:
                raise
            finally:
                try:
                    exc.close()
                except Exception:
                    pass
            msg, code, body = _extract_error_details(err_bytes, exc.code)
            raise TinLabApiError(exc.code, msg, code=code, body=body) from exc
        except urllib.error.URLError as exc:
            raise TinLabApiError(
                0,
                f"Network error contacting TinLab API: {exc.reason}",
                code="NETWORK_ERROR",
            ) from exc

        try:
            return json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise TinLabApiError(
                0,
                f"Invalid JSON response from TinLab API: {exc}",
                code="INVALID_JSON",
            ) from exc

    def health(self) -> dict[str, Any]:
        """Fetch service health and active WASM version from GET /api/health."""
        return self._request_json("GET", "/api/health")

    def get_jwks(self) -> dict[str, Any]:
        """Fetch public Ed25519 JWKS from GET /.well-known/jwks.json."""
        return self._request_json("GET", "/.well-known/jwks.json")

    def get_attestation(self, attestation_id: str) -> dict[str, Any]:
        """Fetch a signed attestation envelope from GET /api/attestations/{attestation_id}."""
        aid = _require_non_empty(attestation_id, "attestation_id")
        encoded = urllib.parse.quote(aid, safe="")
        return self._request_json("GET", f"/api/attestations/{encoded}")

    def verify_remote_attestation(
        self,
        attestation_id: str,
        *,
        expected_origin: str | None = None,
        required_conformance_ids: Sequence[str] | None = None,
        now_unix_secs: int | None = None,
    ) -> AttestationVerificationResult:
        """Fetch JWKS + attestation from TinLab and verify offline with tinlab_trust_gate."""
        jwks = self.get_jwks()
        attestation = self.get_attestation(attestation_id)
        return verify_attestation(
            attestation,
            jwks,
            expected_origin=expected_origin,
            required_conformance_ids=required_conformance_ids,
            now_unix_secs=now_unix_secs,
        )

    def list_scenarios(self) -> dict[str, Any]:
        """Fetch available adversarial test scenarios from GET /api/scenarios."""
        return self._request_json("GET", "/api/scenarios")

    def get_spec_matrix(self) -> dict[str, Any]:
        """Fetch protocol specification matrix from GET /api/spec-matrix."""
        return self._request_json("GET", "/api/spec-matrix")

    def get_ratings(self) -> dict[str, Any]:
        """Fetch signed public ratings feed from GET /api/ratings."""
        return self._request_json("GET", "/api/ratings")

    def get_rubric(self) -> dict[str, Any]:
        """Fetch scoring rubric from GET /api/rubric."""
        return self._request_json("GET", "/api/rubric")

    def get_readiness_audit(self, audit_id: str) -> dict[str, Any]:
        """Fetch a readiness audit report from GET /api/ready/{audit_id}."""
        aid = _require_non_empty(audit_id, "audit_id")
        encoded = urllib.parse.quote(aid, safe="")
        return self._request_json("GET", f"/api/ready/{encoded}")

    def inspect_readiness(self, url: str) -> dict[str, Any]:
        """Trigger a readiness audit via POST /api/ready."""
        target = _require_non_empty(url, "url")
        return self._request_json("POST", "/api/ready", payload={"url": target})

    def inspect(self, url: str, *, kind: str = "auto") -> dict[str, Any]:
        """Trigger a controlled protocol inspection via POST /api/inspect."""
        target = _require_non_empty(url, "url")
        if not isinstance(kind, str) or kind not in ALLOWED_INSPECT_KINDS:
            allowed = ", ".join(sorted(ALLOWED_INSPECT_KINDS))
            raise ValueError(f"kind must be one of: {allowed}")
        return self._request_json("POST", "/api/inspect", payload={"url": target, "kind": kind})


__all__ = [
    "ALLOWED_INSPECT_KINDS",
    "DEFAULT_BASE_URL",
    "DEFAULT_TIMEOUT_SECS",
    "MAX_RESPONSE_BYTES",
    "TinLabApiError",
    "TinLabClient",
]
