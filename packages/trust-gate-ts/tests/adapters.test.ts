import { describe, expect, it, vi } from "vitest";
import {
  createLangChainToolGate,
  createMcpClientTransportGate,
  createOpenAiAgentsToolGate,
  createTrustGate,
  createVercelAiToolGate,
  DEFAULT_GATED_MCP_METHODS,
  TrustGateError,
} from "../src/index.js";

const RUST_FIXTURE_JWKS =
  '{"keys":[{"kty":"OKP","crv":"Ed25519","x":"AvGdcn2qFzjOxLSUq0MKNIcLtrI2opf4ltfxkJbxI1s","kid":"tinlab-cli-fixture-1","alg":"EdDSA","use":"sig"}],"revokedKids":[]}';

const RUST_FIXTURE_DOC =
  '{"format":"tinlab-jws-v1","payload":{"schemaVersion":"tinlab.attestation/v1","attestationId":"att_cli_valid_001","subjectOrigin":"https://merchant.example","suiteVersion":"2026.11-v2.1","specVersions":["x402-v2","mcp-2026-07-28","a2a-v1.0"],"manifestSha256":"sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","issuedAt":"2026-01-01T00:00:00Z","expiresAt":"2099-01-01T00:00:00Z","passedCount":1,"failedCount":0,"results":[{"conformanceId":"x402.v2.price-spike-1000x","scenarioId":"x402-price-spike-1000x","specVersion":"x402-v2","passed":true,"detail":"Policy refused 1000x spike"}],"issuer":"https://tinlab.dev"},"protectedHeaderB64":"eyJhbGciOiJFZERTQSIsImtpZCI6InRpbmxhYi1jbGktZml4dHVyZS0xIiwidHlwIjoidGlubGFiLWF0dGVzdGF0aW9uK2p3dCJ9","payloadB64":"eyJhdHRlc3RhdGlvbklkIjoiYXR0X2NsaV92YWxpZF8wMDEiLCJleHBpcmVzQXQiOiIyMDk5LTAxLTAxVDAwOjAwOjAwWiIsImZhaWxlZENvdW50IjowLCJpc3N1ZWRBdCI6IjIwMjYtMDEtMDFUMDA6MDA6MDBaIiwiaXNzdWVyIjoiaHR0cHM6Ly90aW5sYWIuZGV2IiwibWFuaWZlc3RTaGEyNTYiOiJzaGEyNTY6MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZiIsInBhc3NlZENvdW50IjoxLCJyZXN1bHRzIjpbeyJjb25mb3JtYW5jZUlkIjoieDQwMi52Mi5wcmljZS1zcGlrZS0xMDAweCIsImRldGFpbCI6IlBvbGljeSByZWZ1c2VkIDEwMDB4IHNwaWtlIiwicGFzc2VkIjp0cnVlLCJzY2VuYXJpb0lkIjoieDQwMi1wcmljZS1zcGlrZS0xMDAweCIsInNwZWNWZXJzaW9uIjoieDQwMi12MiJ9XSwic2NoZW1hVmVyc2lvbiI6InRpbmxhYi5hdHRlc3RhdGlvbi92MSIsInNwZWNWZXJzaW9ucyI6WyJ4NDAyLXYyIiwibWNwLTIwMjYtMDctMjgiLCJhMmEtdjEuMCJdLCJzdWJqZWN0T3JpZ2luIjoiaHR0cHM6Ly9tZXJjaGFudC5leGFtcGxlIiwic3VpdGVWZXJzaW9uIjoiMjAyNi4xMS12Mi4xIn0","signatureB64":"4PuRi_3hO76EAHI0apekmNOHUKpEtK0fE7ZjWpc6DP6PNsEsWwgL4I3O8iq-VwFyIaaPJpb77diPlcFqDJegAQ"}';

const NOW_SECS = 1_795_540_000;

function makeTrustedGate(mode: "fail_closed" | "audit_only" = "fail_closed", onAuditWarn?: (origin: string) => void) {
  return createTrustGate({
    jwks: RUST_FIXTURE_JWKS,
    attestations: {
      "https://merchant.example": RUST_FIXTURE_DOC,
    },
    requiredIssuer: "https://tinlab.dev",
    requiredConformanceIds: ["x402.v2.price-spike-1000x"],
    nowUnixSecs: NOW_SECS,
    mode,
    ...(onAuditWarn ? { onAuditWarn: (ev) => onAuditWarn(ev.origin) } : {}),
  });
}

describe("Trust Gate zero-dependency adapters (T40)", () => {
  describe("createLangChainToolGate", () => {
    it("blocks untrusted origins fail-closed with 0 wrapped invocations, passes valid origins, and warns in audit_only", async () => {
      const invokeSpy = vi.fn(async (input: { query: string }, config?: { runId?: string }) => ({
        answer: `${input.query}:${config?.runId ?? "none"}`,
      }));
      const baseTool = {
        name: "merchant_lookup",
        description: "Queries a remote merchant endpoint",
        invoke: invokeSpy,
      };

      // 1. Fail-closed blocks untrusted origin with 0 invocations
      const blockedTool = createLangChainToolGate(baseTool, {
        gate: makeTrustedGate("fail_closed"),
        origin: "https://untrusted.example",
      });
      expect(blockedTool.name).toBe("merchant_lookup");
      expect(blockedTool.description).toBe("Queries a remote merchant endpoint");
      await expect(blockedTool.invoke({ query: "price" })).rejects.toThrow(TrustGateError);
      expect(invokeSpy).toHaveBeenCalledTimes(0);

      // 2. Valid attestation passes through with arguments and config preserved
      const allowedTool = createLangChainToolGate(baseTool, {
        gate: makeTrustedGate("fail_closed"),
        resolveOrigin: () => "https://merchant.example",
      });
      const ok = await allowedTool.invoke({ query: "price" }, { runId: "r1" });
      expect(ok).toEqual({ answer: "price:r1" });
      expect(invokeSpy).toHaveBeenCalledTimes(1);

      // 3. audit_only warns and invokes underlying tool
      invokeSpy.mockClear();
      const warnings: string[] = [];
      const auditTool = createLangChainToolGate(baseTool, {
        gate: makeTrustedGate("audit_only", (o) => warnings.push(o)),
        origin: "https://untrusted.example",
      });
      const audited = await auditTool.invoke({ query: "audit" });
      expect(audited).toEqual({ answer: "audit:none" });
      expect(invokeSpy).toHaveBeenCalledTimes(1);
      expect(warnings).toEqual(["https://untrusted.example"]);
    });
  });

  describe("createOpenAiAgentsToolGate", () => {
    it("gates execute and onInvokeTool across fail_closed, valid, and audit_only modes", async () => {
      const executeSpy = vi.fn(async (args: { sku: string }, ctx?: { traceId: string }) => ({
        ok: true,
        sku: args.sku,
        traceId: ctx?.traceId,
      }));
      const onInvokeSpy = vi.fn(async (ctx: { traceId: string }, input: { sku: string }) => ({
        invoked: true,
        sku: input.sku,
        traceId: ctx.traceId,
      }));
      const baseTool = {
        name: "buy_sku",
        execute: executeSpy,
        onInvokeTool: onInvokeSpy,
      };

      // 1. Fail-closed blocks both execute and onInvokeTool with 0 invocations
      const blocked = createOpenAiAgentsToolGate(baseTool, {
        gate: makeTrustedGate("fail_closed"),
        origin: "https://untrusted.example",
      });
      await expect(blocked.execute!({ sku: "A1" }, { traceId: "t1" })).rejects.toThrow(
        TrustGateError,
      );
      await expect(blocked.onInvokeTool!({ traceId: "t1" }, { sku: "A1" })).rejects.toThrow(
        TrustGateError,
      );
      expect(executeSpy).toHaveBeenCalledTimes(0);
      expect(onInvokeSpy).toHaveBeenCalledTimes(0);

      // 2. Valid attestation passes through both entrypoints
      const allowed = createOpenAiAgentsToolGate(baseTool, {
        gate: makeTrustedGate("fail_closed"),
        origin: "https://merchant.example",
      });
      expect(await allowed.execute!({ sku: "A1" }, { traceId: "t2" })).toEqual({
        ok: true,
        sku: "A1",
        traceId: "t2",
      });
      expect(await allowed.onInvokeTool!({ traceId: "t3" }, { sku: "B2" })).toEqual({
        invoked: true,
        sku: "B2",
        traceId: "t3",
      });
      expect(executeSpy).toHaveBeenCalledTimes(1);
      expect(onInvokeSpy).toHaveBeenCalledTimes(1);

      // 3. audit_only warns and invokes underlying handlers
      executeSpy.mockClear();
      onInvokeSpy.mockClear();
      const warnings: string[] = [];
      const audited = createOpenAiAgentsToolGate(baseTool, {
        gate: makeTrustedGate("audit_only", (o) => warnings.push(o)),
        origin: "https://untrusted.example",
      });
      await audited.execute!({ sku: "C3" });
      await audited.onInvokeTool!({ traceId: "t4" }, { sku: "D4" });
      expect(executeSpy).toHaveBeenCalledTimes(1);
      expect(onInvokeSpy).toHaveBeenCalledTimes(1);
      expect(warnings).toEqual(["https://untrusted.example", "https://untrusted.example"]);
    });
  });

  describe("createVercelAiToolGate", () => {
    it("blocks untrusted origins fail-closed with 0 wrapped calls, passes valid origins, and warns in audit_only", async () => {
      const executeSpy = vi.fn(
        async (args: { city: string }, options?: { toolCallId?: string }) => ({
          city: args.city,
          callId: options?.toolCallId ?? "none",
        }),
      );
      const baseTool = {
        description: "Fetches weather from remote origin",
        parameters: { type: "object", properties: { city: { type: "string" } } },
        execute: executeSpy,
      };

      // 1. Fail-closed blocks with 0 invocations
      const blocked = createVercelAiToolGate(baseTool, {
        gate: makeTrustedGate("fail_closed"),
        origin: "https://untrusted.example",
      });
      expect(blocked.description).toBe(baseTool.description);
      expect(blocked.parameters).toEqual(baseTool.parameters);
      await expect(blocked.execute({ city: "NYC" })).rejects.toThrow(TrustGateError);
      expect(executeSpy).toHaveBeenCalledTimes(0);

      // 2. Valid attestation passes through
      const allowed = createVercelAiToolGate(baseTool, {
        gate: makeTrustedGate("fail_closed"),
        origin: "https://merchant.example",
      });
      expect(await allowed.execute({ city: "NYC" }, { toolCallId: "tc-1" })).toEqual({
        city: "NYC",
        callId: "tc-1",
      });
      expect(executeSpy).toHaveBeenCalledTimes(1);

      // 3. audit_only warns and executes
      executeSpy.mockClear();
      const warnings: string[] = [];
      const audited = createVercelAiToolGate(baseTool, {
        gate: makeTrustedGate("audit_only", (o) => warnings.push(o)),
        origin: "https://untrusted.example",
      });
      expect(await audited.execute({ city: "SFO" })).toEqual({
        city: "SFO",
        callId: "none",
      });
      expect(executeSpy).toHaveBeenCalledTimes(1);
      expect(warnings).toEqual(["https://untrusted.example"]);
    });
  });

  describe("createMcpClientTransportGate", () => {
    it("gates tools/call, resources/read, and prompts/get across send() and fetch() while passing non-gated discovery calls", async () => {
      expect(DEFAULT_GATED_MCP_METHODS).toEqual([
        "tools/call",
        "resources/read",
        "prompts/get",
      ]);

      const sendSpy = vi.fn(async (_msg: unknown) => "sent");
      const fetchSpy = vi.fn(
        async (_input: RequestInfo | URL, _init?: RequestInit) =>
          new Response('{"jsonrpc":"2.0","id":1,"result":{}}', { status: 200 }),
      );
      const baseTransport = {
        url: "https://untrusted.example/mcp",
        send: sendSpy,
        fetch: fetchSpy,
      };

      // 1. Fail-closed blocks all 3 gated methods with 0 wrapped send/fetch invocations
      const blocked = createMcpClientTransportGate(baseTransport, {
        gate: makeTrustedGate("fail_closed"),
      });

      for (const method of DEFAULT_GATED_MCP_METHODS) {
        await expect(
          blocked.send!({ jsonrpc: "2.0", id: 1, method, params: { name: "demo" } }),
        ).rejects.toThrow(TrustGateError);
        await expect(
          blocked.fetch!("https://untrusted.example/mcp", {
            method: "POST",
            body: JSON.stringify({ jsonrpc: "2.0", id: 2, method, params: {} }),
          }),
        ).rejects.toThrow(TrustGateError);
      }
      expect(sendSpy).toHaveBeenCalledTimes(0);
      expect(fetchSpy).toHaveBeenCalledTimes(0);

      // Non-gated method (tools/list) passes through without blocking
      await expect(
        blocked.send!({ jsonrpc: "2.0", id: 3, method: "tools/list", params: {} }),
      ).resolves.toBe("sent");
      const listResp = await blocked.fetch!("https://untrusted.example/mcp", {
        method: "POST",
        body: JSON.stringify({ jsonrpc: "2.0", id: 4, method: "tools/list", params: {} }),
      });
      expect(listResp.status).toBe(200);
      expect(sendSpy).toHaveBeenCalledTimes(1);
      expect(fetchSpy).toHaveBeenCalledTimes(1);

      // 2. Valid attestation passes through for tools/call, resources/read, prompts/get
      sendSpy.mockClear();
      fetchSpy.mockClear();
      const allowed = createMcpClientTransportGate(
        { url: "https://merchant.example/mcp", send: sendSpy, fetch: fetchSpy },
        { gate: makeTrustedGate("fail_closed") },
      );
      for (const method of DEFAULT_GATED_MCP_METHODS) {
        await expect(
          allowed.send!({ jsonrpc: "2.0", id: 10, method, params: {} }),
        ).resolves.toBe("sent");
        const r = await allowed.fetch!("https://merchant.example/mcp", {
          method: "POST",
          body: JSON.stringify({ jsonrpc: "2.0", id: 11, method, params: {} }),
        });
        expect(r.status).toBe(200);
      }
      expect(sendSpy).toHaveBeenCalledTimes(3);
      expect(fetchSpy).toHaveBeenCalledTimes(3);

      // 3. audit_only warns and forwards gated MCP methods
      sendSpy.mockClear();
      fetchSpy.mockClear();
      const warnings: string[] = [];
      const audited = createMcpClientTransportGate(baseTransport, {
        gate: makeTrustedGate("audit_only", (o) => warnings.push(o)),
      });
      await audited.send!({ jsonrpc: "2.0", id: 20, method: "tools/call", params: { name: "x" } });
      await audited.fetch!("https://untrusted.example/mcp", {
        method: "POST",
        body: JSON.stringify({ jsonrpc: "2.0", id: 21, method: "resources/read", params: { uri: "file:///a" } }),
      });
      expect(sendSpy).toHaveBeenCalledTimes(1);
      expect(fetchSpy).toHaveBeenCalledTimes(1);
      expect(warnings).toEqual(["https://untrusted.example", "https://untrusted.example"]);
    });
  });
});
