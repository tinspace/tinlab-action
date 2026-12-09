import { type FetchLike, type TrustGate, TrustGateError } from "../gate.js";
import type { AttestationInput } from "../verify.js";

/** Default MCP JSON-RPC methods gated by {@link createMcpClientTransportGate}. */
export const DEFAULT_GATED_MCP_METHODS: readonly string[] = [
  "tools/call",
  "resources/read",
  "prompts/get",
];

/** Minimal duck-typed JSON-RPC 2.0 message structure. */
export interface McpJsonRpcMessage {
  readonly jsonrpc?: string;
  readonly id?: string | number | null;
  readonly method?: string;
  readonly params?: unknown;
  readonly [key: string]: unknown;
}

/** Duck-typed MCP Streamable HTTP client transport (`send(message)` and/or `fetch`). */
export interface McpClientTransportLike<TMessage = McpJsonRpcMessage, TSendResult = unknown> {
  readonly url?: string | URL;
  send?: (message: TMessage) => Promise<TSendResult> | TSendResult;
  fetch?: FetchLike;
}

/** Configuration options for {@link createMcpClientTransportGate}. */
export interface McpClientTransportGateOptions {
  /** TrustGate instance enforcing fail-closed or audit-only origin attestation checks. */
  readonly gate: TrustGate;
  /** Origin of the MCP server; defaults to `transport.url` or the `fetch` request URL origin. */
  readonly origin?: string;
  /** Optional inline attestation document override passed to `gate.assertOrigin`. */
  readonly attestation?: AttestationInput;
  /** JSON-RPC methods requiring attestation verification (default: `tools/call`, `resources/read`, `prompts/get`). */
  readonly gatedMethods?: readonly string[];
  /** When `true`, verify origin attestation for every `send`/`fetch` call regardless of JSON-RPC method. */
  readonly verifyAllRequests?: boolean;
}

function extractMethodsFromPayload(payload: unknown): string[] {
  if (Array.isArray(payload)) {
    const out: string[] = [];
    for (const item of payload) {
      if (item && typeof item === "object" && typeof (item as { method?: unknown }).method === "string") {
        out.push((item as { method: string }).method);
      }
    }
    return out;
  }
  if (
    payload &&
    typeof payload === "object" &&
    typeof (payload as { method?: unknown }).method === "string"
  ) {
    return [(payload as { method: string }).method];
  }
  return [];
}

function shouldGatePayload(
  payload: unknown,
  gatedSet: ReadonlySet<string>,
  verifyAllRequests: boolean,
): boolean {
  if (verifyAllRequests) {
    return true;
  }
  const methods = extractMethodsFromPayload(payload);
  return methods.some((m) => gatedSet.has(m));
}

function extractOriginCandidate(value: string | URL | undefined): string | undefined {
  if (value === undefined) {
    return undefined;
  }
  const raw = value instanceof URL ? value.toString() : value.trim();
  return raw === "" ? undefined : raw;
}

function extractFetchUrl(input: RequestInfo | URL): string {
  if (typeof input === "string") {
    return input;
  }
  if (input instanceof URL) {
    return input.toString();
  }
  return input.url;
}

function tryParseJsonBody(body: BodyInit | null | undefined): { parsed: unknown; ok: boolean } {
  if (typeof body === "string") {
    try {
      return { parsed: JSON.parse(body) as unknown, ok: true };
    } catch {
      return { parsed: undefined, ok: false };
    }
  }
  if (body instanceof Uint8Array || body instanceof ArrayBuffer) {
    try {
      const bytes = body instanceof Uint8Array ? body : new Uint8Array(body);
      const text = new TextDecoder().decode(bytes);
      return { parsed: JSON.parse(text) as unknown, ok: true };
    } catch {
      return { parsed: undefined, ok: false };
    }
  }
  return { parsed: undefined, ok: false };
}

/**
 * Wraps a duck-typed MCP Streamable HTTP client transport (`send(message)` and/or `fetch`),
 * verifying origin attestation via TinLab Trust Gate before `tools/call`, `resources/read`,
 * and `prompts/get` (or custom `gatedMethods`).
 *
 * In `fail_closed` mode, failed verification throws {@link TrustGateError} with zero
 * calls to the wrapped transport's `send` or `fetch` methods.
 */
export function createMcpClientTransportGate<
  TMessage = McpJsonRpcMessage,
  TSendResult = unknown,
  TTransport extends McpClientTransportLike<TMessage, TSendResult> = McpClientTransportLike<
    TMessage,
    TSendResult
  >,
>(
  transport: TTransport & McpClientTransportLike<TMessage, TSendResult>,
  options: McpClientTransportGateOptions,
): TTransport {
  const hasSend = typeof transport?.send === "function";
  const hasFetch = typeof transport?.fetch === "function";
  if (!transport || (!hasSend && !hasFetch)) {
    throw new TrustGateError(
      "INVALID_TRANSPORT",
      "createMcpClientTransportGate requires a transport with a send(message) and/or fetch method",
      "",
    );
  }

  const gatedSet = new Set<string>(options.gatedMethods ?? DEFAULT_GATED_MCP_METHODS);
  const verifyAllRequests = options.verifyAllRequests ?? false;
  const fallbackOrigin =
    extractOriginCandidate(options.origin) ?? extractOriginCandidate(transport.url);

  const requireOrigin = (requestUrl?: string): string => {
    const resolved = fallbackOrigin ?? (requestUrl ? requestUrl.trim() : undefined);
    if (!resolved) {
      throw new TrustGateError(
        "MISSING_ORIGIN",
        "createMcpClientTransportGate requires options.origin, transport.url, or a fetch request URL",
        "",
      );
    }
    return resolved;
  };

  const overrides: Partial<McpClientTransportLike<TMessage, TSendResult>> = {};

  if (hasSend) {
    const origSend = transport.send!;
    overrides.send = async (message: TMessage): Promise<TSendResult> => {
      if (shouldGatePayload(message, gatedSet, verifyAllRequests)) {
        const targetOrigin = requireOrigin();
        await options.gate.assertOrigin(targetOrigin, options.attestation);
      }
      return await origSend.call(transport, message);
    };
  }

  if (hasFetch) {
    const origFetch = transport.fetch!;
    overrides.fetch = async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
      const reqUrl = extractFetchUrl(input);
      const method = (
        init?.method ??
        (typeof Request !== "undefined" && input instanceof Request ? input.method : "GET")
      ).toUpperCase();

      let needsGate = verifyAllRequests;
      if (!needsGate) {
        if (init?.body !== undefined && init?.body !== null) {
          const parsedBody = tryParseJsonBody(init.body);
          if (parsedBody.ok) {
            needsGate = shouldGatePayload(parsedBody.parsed, gatedSet, false);
          } else {
            // Fail closed when a POST body cannot be inspected for JSON-RPC method.
            needsGate = method === "POST";
          }
        } else if (typeof Request !== "undefined" && input instanceof Request && method === "POST") {
          try {
            const text = await input.clone().text();
            const parsed = JSON.parse(text) as unknown;
            needsGate = shouldGatePayload(parsed, gatedSet, false);
          } catch {
            needsGate = true;
          }
        }
      }

      if (needsGate) {
        const targetOrigin = requireOrigin(reqUrl);
        await options.gate.assertOrigin(targetOrigin, options.attestation);
      }
      return await origFetch.call(transport, input, init);
    };
  }

  return Object.assign(
    Object.create(Object.getPrototypeOf(transport) as object | null),
    transport,
    overrides,
  ) as TTransport;
}
