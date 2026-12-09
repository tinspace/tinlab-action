"""Unit tests for the pure-stdlib TinLab Python SDK (packages/tinlab-py)."""

from __future__ import annotations

import io
import json
import unittest
import urllib.error
import urllib.request
from typing import Any
from unittest import mock

import tinlab
from tinlab import (
    ALLOWED_INSPECT_KINDS,
    DEFAULT_BASE_URL,
    DEFAULT_TIMEOUT_SECS,
    MAX_RESPONSE_BYTES,
    TinLabApiError,
    TinLabClient,
    TrustGate,
    verify_attestation,
)


class _FakeResponse:
    def __init__(self, body: bytes, status: int = 200) -> None:
        self._body = body
        self.status = status

    def read(self, amt: int = -1) -> bytes:
        if amt is None or amt < 0:
            return self._body
        return self._body[:amt]

    def getcode(self) -> int:
        return self.status

    def __enter__(self) -> _FakeResponse:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        return None


class _RecordingOpener:
    def __init__(self, handler: Any) -> None:
        self._handler = handler
        self.calls: list[tuple[urllib.request.Request, float]] = []

    def open(self, request: urllib.request.Request, timeout: float = 0.0) -> Any:
        self.calls.append((request, timeout))
        return self._handler(request, timeout)


class TinLabExportsTests(unittest.TestCase):
    def test_version_and_reexports(self) -> None:
        self.assertEqual(tinlab.__version__, "0.1.0")
        self.assertIs(tinlab.TrustGate, TrustGate)
        self.assertIs(tinlab.verify_attestation, verify_attestation)
        self.assertEqual(DEFAULT_BASE_URL, "https://tinlab.dev")
        self.assertEqual(DEFAULT_TIMEOUT_SECS, 30.0)
        self.assertEqual(MAX_RESPONSE_BYTES, 2 * 1024 * 1024)
        self.assertEqual(ALLOWED_INSPECT_KINDS, frozenset({"auto", "x402", "mcp", "a2a"}))
        self.assertTrue(hasattr(tinlab, "trust_gate"))
        for symbol in tinlab.__all__:
            self.assertTrue(hasattr(tinlab, symbol), f"missing exported symbol: {symbol}")


class TinLabClientInitTests(unittest.TestCase):
    def test_https_enforcement_and_loopback_exceptions(self) -> None:
        client = TinLabClient("https://tinlab.dev///")
        self.assertEqual(client.base_url, "https://tinlab.dev")

        for loopback in ("http://localhost:8787/", "http://127.0.0.1:8787", "http://[::1]:8787"):
            c = TinLabClient(loopback)
            self.assertEqual(c.base_url, loopback.rstrip("/"))

        with self.assertRaises(ValueError):
            TinLabClient("http://example.com")

        opt_in = TinLabClient("http://example.com", allow_insecure_http=True)
        self.assertEqual(opt_in.base_url, "http://example.com")

        for bad_url in ("", "   ", "ftp://tinlab.dev", "https://user:pass@tinlab.dev"):
            with self.assertRaises(ValueError):
                TinLabClient(bad_url)

    def test_timeout_validation(self) -> None:
        for bad_timeout in (0, -1.5, True, float("nan"), float("inf")):
            with self.assertRaises(ValueError):
                TinLabClient(timeout=bad_timeout)  # type: ignore[arg-type]


class TinLabClientRequestsTests(unittest.TestCase):
    def test_all_get_and_post_routes_and_headers(self) -> None:
        def handler(req: urllib.request.Request, timeout: float) -> _FakeResponse:
            self.assertEqual(timeout, 12.5)
            headers = {k.lower(): v for k, v in req.header_items()}
            self.assertEqual(headers.get("accept"), "application/json")
            self.assertEqual(headers.get("user-agent"), "tinlab-py/0.1.0")
            self.assertNotIn("origin", headers)

            method = req.get_method()
            path = urllib.parse.urlsplit(req.full_url).path
            if method == "POST":
                self.assertEqual(headers.get("content-type"), "application/json")
                body = json.loads((req.data or b"{}").decode("utf-8"))
                return _FakeResponse(json.dumps({"method": method, "path": path, "body": body}).encode("utf-8"))
            return _FakeResponse(json.dumps({"method": method, "path": path}).encode("utf-8"))

        opener = _RecordingOpener(handler)
        client = TinLabClient("https://tinlab.dev/", timeout=12.5, opener=opener)

        self.assertEqual(client.health(), {"method": "GET", "path": "/api/health"})
        self.assertEqual(client.get_jwks(), {"method": "GET", "path": "/.well-known/jwks.json"})
        self.assertEqual(
            client.get_attestation("att/1 2"),
            {"method": "GET", "path": "/api/attestations/att%2F1%202"},
        )
        self.assertEqual(client.list_scenarios(), {"method": "GET", "path": "/api/scenarios"})
        self.assertEqual(client.get_spec_matrix(), {"method": "GET", "path": "/api/spec-matrix"})
        self.assertEqual(client.get_ratings(), {"method": "GET", "path": "/api/ratings"})
        self.assertEqual(client.get_rubric(), {"method": "GET", "path": "/api/rubric"})
        self.assertEqual(
            client.get_readiness_audit("aud/42"),
            {"method": "GET", "path": "/api/ready/aud%2F42"},
        )
        self.assertEqual(
            client.inspect_readiness("https://agent.example.com"),
            {
                "method": "POST",
                "path": "/api/ready",
                "body": {"url": "https://agent.example.com"},
            },
        )
        self.assertEqual(
            client.inspect("https://agent.example.com/mcp", kind="mcp"),
            {
                "method": "POST",
                "path": "/api/inspect",
                "body": {"url": "https://agent.example.com/mcp", "kind": "mcp"},
            },
        )
        self.assertEqual(len(opener.calls), 10)

    def test_callable_opener_supported(self) -> None:
        def callable_opener(req: urllib.request.Request, timeout: float) -> _FakeResponse:
            return _FakeResponse(json.dumps({"ok": True, "url": req.full_url, "timeout": timeout}).encode("utf-8"))

        client = TinLabClient("http://127.0.0.1:8787", timeout=5.0, opener=callable_opener)
        res = client.health()
        self.assertEqual(res, {"ok": True, "url": "http://127.0.0.1:8787/api/health", "timeout": 5.0})

    def test_verify_remote_attestation_delegation(self) -> None:
        jwks_doc = {"keys": [{"kty": "OKP", "crv": "Ed25519", "x": "abc", "kid": "k1"}]}
        att_doc = {"format": "tinlab-attestation-jws-v1", "payload": {"id": "att_1"}}

        def handler(req: urllib.request.Request, timeout: float) -> _FakeResponse:
            path = urllib.parse.urlsplit(req.full_url).path
            if path == "/.well-known/jwks.json":
                return _FakeResponse(json.dumps(jwks_doc).encode("utf-8"))
            if path == "/api/attestations/att_1":
                return _FakeResponse(json.dumps(att_doc).encode("utf-8"))
            raise AssertionError(f"unexpected path: {path}")

        client = TinLabClient(opener=handler)
        sentinel = object()
        with mock.patch("tinlab.client.verify_attestation", return_value=sentinel) as mocked:
            result = client.verify_remote_attestation(
                "att_1",
                expected_origin="https://agent.example.com",
                required_conformance_ids=("x402.v2.payment-required",),
                now_unix_secs=1700000000,
            )

        self.assertIs(result, sentinel)
        mocked.assert_called_once_with(
            att_doc,
            jwks_doc,
            expected_origin="https://agent.example.com",
            required_conformance_ids=("x402.v2.payment-required",),
            now_unix_secs=1700000000,
        )


class TinLabClientErrorTests(unittest.TestCase):
    def test_http_error_json_and_non_json(self) -> None:
        def json_err_opener(req: urllib.request.Request, timeout: float) -> Any:
            raise urllib.error.HTTPError(
                req.full_url,
                404,
                "Not Found",
                {},  # type: ignore[arg-type]
                io.BytesIO(json.dumps({"ok": False, "error": "Attestation missing", "code": "NOT_FOUND"}).encode("utf-8")),
            )

        client = TinLabClient(opener=json_err_opener)
        with self.assertRaises(TinLabApiError) as ctx:
            client.get_attestation("att_missing")
        self.assertEqual(ctx.exception.status, 404)
        self.assertEqual(ctx.exception.code, "NOT_FOUND")
        self.assertEqual(ctx.exception.message, "Attestation missing")
        self.assertEqual(ctx.exception.body, {"ok": False, "error": "Attestation missing", "code": "NOT_FOUND"})

        def text_err_opener(req: urllib.request.Request, timeout: float) -> Any:
            raise urllib.error.HTTPError(
                req.full_url,
                502,
                "Bad Gateway",
                {},  # type: ignore[arg-type]
                io.BytesIO(b"upstream gateway failure"),
            )

        client_text = TinLabClient(opener=text_err_opener)
        with self.assertRaises(TinLabApiError) as ctx_text:
            client_text.health()
        self.assertEqual(ctx_text.exception.status, 502)
        self.assertIsNone(ctx_text.exception.code)
        self.assertEqual(ctx_text.exception.message, "upstream gateway failure")

    def test_network_invalid_json_and_oversized_response(self) -> None:
        def url_err_opener(_req: urllib.request.Request, timeout: float) -> Any:
            raise urllib.error.URLError("connection refused")

        with self.assertRaises(TinLabApiError) as ctx_net:
            TinLabClient(opener=url_err_opener).health()
        self.assertEqual(ctx_net.exception.status, 0)
        self.assertEqual(ctx_net.exception.code, "NETWORK_ERROR")

        def bad_json_opener(_req: urllib.request.Request, timeout: float) -> _FakeResponse:
            return _FakeResponse(b"{not-json")

        with self.assertRaises(TinLabApiError) as ctx_json:
            TinLabClient(opener=bad_json_opener).health()
        self.assertEqual(ctx_json.exception.status, 0)
        self.assertEqual(ctx_json.exception.code, "INVALID_JSON")

        def huge_opener(_req: urllib.request.Request, timeout: float) -> _FakeResponse:
            return _FakeResponse(b"x" * (MAX_RESPONSE_BYTES + 1))

        with self.assertRaises(TinLabApiError) as ctx_big:
            TinLabClient(opener=huge_opener).health()
        self.assertEqual(ctx_big.exception.status, 0)
        self.assertEqual(ctx_big.exception.code, "RESPONSE_TOO_LARGE")

    def test_input_validation_errors(self) -> None:
        client = TinLabClient(opener=lambda *_args, **_kwargs: _FakeResponse(b"{}"))
        for empty in ("", "   "):
            with self.assertRaises(ValueError):
                client.get_attestation(empty)
            with self.assertRaises(ValueError):
                client.get_readiness_audit(empty)
            with self.assertRaises(ValueError):
                client.inspect_readiness(empty)
            with self.assertRaises(ValueError):
                client.inspect(empty)

        with self.assertRaises(ValueError):
            client.inspect("https://agent.example.com", kind="invalid")


if __name__ == "__main__":
    unittest.main()
