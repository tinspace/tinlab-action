from __future__ import annotations

import asyncio
from pathlib import Path
import sys
import unittest

PACKAGE_ROOT = Path(__file__).resolve().parents[1]
if str(PACKAGE_ROOT) not in sys.path:
    sys.path.insert(0, str(PACKAGE_ROOT))

from tinlab_trust_gate import (  # noqa: E402
    DEFAULT_GATED_MCP_METHODS,
    TrustGate,
    TrustGateError,
    wrap_mcp_client,
    wrap_tool,
)

RUST_FIXTURE_JWKS = (
    '{"keys":[{"kty":"OKP","crv":"Ed25519","x":"AvGdcn2qFzjOxLSUq0MKNIcLtrI2opf4ltfxkJbxI1s",'
    '"kid":"tinlab-cli-fixture-1","alg":"EdDSA","use":"sig"}],"revokedKids":[]}'
)

RUST_FIXTURE_DOC = (
    '{"format":"tinlab-jws-v1","payload":{"schemaVersion":"tinlab.attestation/v1",'
    '"attestationId":"att_cli_valid_001","subjectOrigin":"https://merchant.example",'
    '"suiteVersion":"2026.11-v2.1","specVersions":["x402-v2","mcp-2026-07-28","a2a-v1.0"],'
    '"manifestSha256":"sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",'
    '"issuedAt":"2026-01-01T00:00:00Z","expiresAt":"2099-01-01T00:00:00Z","passedCount":1,'
    '"failedCount":0,"results":[{"conformanceId":"x402.v2.price-spike-1000x",'
    '"scenarioId":"x402-price-spike-1000x","specVersion":"x402-v2","passed":true,'
    '"detail":"Policy refused 1000x spike"}],"issuer":"https://tinlab.dev"},'
    '"protectedHeaderB64":"eyJhbGciOiJFZERTQSIsImtpZCI6InRpbmxhYi1jbGktZml4dHVyZS0xIiwidHlwIjoidGlubGFiLWF0dGVzdGF0aW9uK2p3dCJ9",'
    '"payloadB64":"eyJhdHRlc3RhdGlvbklkIjoiYXR0X2NsaV92YWxpZF8wMDEiLCJleHBpcmVzQXQiOiIyMDk5LTAxLTAxVDAwOjAwOjAwWiIsImZhaWxlZENvdW50IjowLCJpc3N1ZWRBdCI6IjIwMjYtMDEtMDFUMDA6MDA6MDBaIiwiaXNzdWVyIjoiaHR0cHM6Ly90aW5sYWIuZGV2IiwibWFuaWZlc3RTaGEyNTYiOiJzaGEyNTY6MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZiIsInBhc3NlZENvdW50IjoxLCJyZXN1bHRzIjpbeyJjb25mb3JtYW5jZUlkIjoieDQwMi52Mi5wcmljZS1zcGlrZS0xMDAweCIsImRldGFpbCI6IlBvbGljeSByZWZ1c2VkIDEwMDB4IHNwaWtlIiwicGFzc2VkIjp0cnVlLCJzY2VuYXJpb0lkIjoieDQwMi1wcmljZS1zcGlrZS0xMDAweCIsInNwZWNWZXJzaW9uIjoieDQwMi12MiJ9XSwic2NoZW1hVmVyc2lvbiI6InRpbmxhYi5hdHRlc3RhdGlvbi92MSIsInNwZWNWZXJzaW9ucyI6WyJ4NDAyLXYyIiwibWNwLTIwMjYtMDctMjgiLCJhMmEtdjEuMCJdLCJzdWJqZWN0T3JpZ2luIjoiaHR0cHM6Ly9tZXJjaGFudC5leGFtcGxlIiwic3VpdGVWZXJzaW9uIjoiMjAyNi4xMS12Mi4xIn0",'
    '"signatureB64":"4PuRi_3hO76EAHI0apekmNOHUKpEtK0fE7ZjWpc6DP6PNsEsWwgL4I3O8iq-VwFyIaaPJpb77diPlcFqDJegAQ"}'
)

NOW_SECS = 1_795_540_000


def _make_gate(mode: str = "fail_closed", warnings: list[str] | None = None) -> TrustGate:
    return TrustGate(
        jwks=RUST_FIXTURE_JWKS,
        attestations={"https://merchant.example": RUST_FIXTURE_DOC},
        required_issuer="https://tinlab.dev",
        required_conformance_ids=["x402.v2.price-spike-1000x"],
        now_unix_secs=NOW_SECS,
        mode=mode,
        on_audit_warn=(lambda ev: warnings.append(str(ev["origin"]))) if warnings is not None else None,
    )


class DummyTool:
    name = "merchant_quote"

    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []

    def invoke(self, query: str) -> str:
        self.calls.append(("invoke", query))
        return f"quote:{query}"

    def execute(self, query: str) -> str:
        self.calls.append(("execute", query))
        return f"exec:{query}"


class DummyMcpClient:
    def __init__(self, url: str) -> None:
        self.url = url
        self.calls: list[tuple[str, object]] = []

    def send(self, message: dict[str, object]) -> str:
        self.calls.append(("send", message))
        return "sent"

    def call_tool(self, name: str, arguments: dict[str, object]) -> dict[str, object]:
        self.calls.append(("call_tool", (name, arguments)))
        return {"ok": True, "tool": name}

    def read_resource(self, uri: str) -> str:
        self.calls.append(("read_resource", uri))
        return f"resource:{uri}"

    def get_prompt(self, name: str) -> str:
        self.calls.append(("get_prompt", name))
        return f"prompt:{name}"


class TrustGateAdaptersTests(unittest.TestCase):
    def test_wrap_tool_callable_and_object_modes(self) -> None:
        fn_calls: list[str] = []

        def fetch_quote(symbol: str) -> str:
            fn_calls.append(symbol)
            return f"px:{symbol}"

        # 1. Fail-closed blocks untrusted origin with 0 wrapped invocations
        blocked_fn = wrap_tool(_make_gate("fail_closed"), fetch_quote, origin="https://untrusted.example")
        with self.assertRaises(TrustGateError):
            blocked_fn("ETH")
        self.assertEqual(len(fn_calls), 0)

        # 2. Valid attestation passes through
        allowed_fn = wrap_tool(_make_gate("fail_closed"), fetch_quote, origin="https://merchant.example")
        self.assertEqual(allowed_fn("ETH"), "px:ETH")
        self.assertEqual(fn_calls, ["ETH"])

        # 3. audit_only warns and invokes wrapped function
        warnings: list[str] = []
        audit_fn = wrap_tool(
            _make_gate("audit_only", warnings),
            fetch_quote,
            origin="https://untrusted.example",
        )
        self.assertEqual(audit_fn("BTC"), "px:BTC")
        self.assertEqual(warnings, ["https://untrusted.example"])

        # 4. Duck-typed tool object (invoke & execute)
        tool = DummyTool()
        blocked_tool = wrap_tool(_make_gate("fail_closed"), tool, origin="https://untrusted.example")
        with self.assertRaises(TrustGateError):
            blocked_tool.invoke("usd")
        with self.assertRaises(TrustGateError):
            blocked_tool.execute("usd")
        self.assertEqual(len(tool.calls), 0)

        allowed_tool = wrap_tool(_make_gate("fail_closed"), tool, origin="https://merchant.example")
        self.assertEqual(allowed_tool.name, "merchant_quote")
        self.assertEqual(allowed_tool.invoke("usd"), "quote:usd")
        self.assertEqual(allowed_tool.execute("eur"), "exec:eur")
        self.assertEqual(tool.calls, [("invoke", "usd"), ("execute", "eur")])

    def test_wrap_tool_async_callable(self) -> None:
        calls: list[str] = []

        async def async_tool(arg: str) -> str:
            calls.append(arg)
            return f"async:{arg}"

        blocked = wrap_tool(_make_gate("fail_closed"), async_tool, origin="https://untrusted.example")
        with self.assertRaises(TrustGateError):
            asyncio.run(blocked("x"))
        self.assertEqual(calls, [])

        allowed = wrap_tool(_make_gate("fail_closed"), async_tool, origin="https://merchant.example")
        self.assertEqual(asyncio.run(allowed("ok")), "async:ok")
        self.assertEqual(calls, ["ok"])

    def test_wrap_mcp_client_fail_closed_valid_and_audit_only(self) -> None:
        self.assertEqual(
            DEFAULT_GATED_MCP_METHODS,
            frozenset({"tools/call", "resources/read", "prompts/get"}),
        )

        # 1. Fail-closed blocks gated methods with 0 underlying calls
        untrusted = DummyMcpClient("https://untrusted.example/mcp")
        blocked = wrap_mcp_client(_make_gate("fail_closed"), untrusted)
        for method in ("tools/call", "resources/read", "prompts/get"):
            with self.assertRaises(TrustGateError):
                blocked.send({"jsonrpc": "2.0", "id": 1, "method": method, "params": {}})
        with self.assertRaises(TrustGateError):
            blocked.call_tool("pay", {"amount": 10})
        with self.assertRaises(TrustGateError):
            blocked.read_resource("file:///secret")
        with self.assertRaises(TrustGateError):
            blocked.get_prompt("summary")
        self.assertEqual(len(untrusted.calls), 0)

        # Non-gated method (tools/list) passes through
        self.assertEqual(
            blocked.send({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
            "sent",
        )
        self.assertEqual(len(untrusted.calls), 1)

        # 2. Valid attestation passes through all gated methods
        trusted = DummyMcpClient("https://merchant.example/mcp")
        allowed = wrap_mcp_client(_make_gate("fail_closed"), trusted)
        self.assertEqual(
            allowed.send({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {}}),
            "sent",
        )
        self.assertEqual(allowed.call_tool("quote", {}), {"ok": True, "tool": "quote"})
        self.assertEqual(allowed.read_resource("https://merchant.example/doc"), "resource:https://merchant.example/doc")
        self.assertEqual(allowed.get_prompt("audit"), "prompt:audit")
        self.assertEqual(len(trusted.calls), 4)

        # 3. audit_only warns and forwards
        warnings: list[str] = []
        audit_client = DummyMcpClient("https://untrusted.example/mcp")
        audited = wrap_mcp_client(_make_gate("audit_only", warnings), audit_client)
        self.assertEqual(audited.call_tool("quote", {}), {"ok": True, "tool": "quote"})
        self.assertEqual(len(audit_client.calls), 1)
        self.assertEqual(warnings, ["https://untrusted.example"])


if __name__ == "__main__":
    unittest.main()
