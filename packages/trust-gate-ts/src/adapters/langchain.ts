import { type TrustGate, TrustGateError } from "../gate.js";
import type { AttestationInput } from "../verify.js";

/** Duck-typed LangChain tool interface (zero runtime dependency on `@langchain/core`). */
export interface LangChainToolLike<TInput = unknown, TOutput = unknown, TConfig = unknown> {
  readonly name: string;
  readonly description?: string;
  invoke(input: TInput, config?: TConfig): Promise<TOutput> | TOutput;
}

/** Configuration options for {@link createLangChainToolGate}. */
export interface LangChainToolGateOptions<TInput = unknown, TConfig = unknown> {
  /** TrustGate instance enforcing fail-closed or audit-only origin attestation checks. */
  readonly gate: TrustGate;
  /** Static HTTPS origin (or loopback HTTP origin if enabled on the gate) to verify. */
  readonly origin?: string;
  /** Dynamic origin resolver invoked per tool call when origin depends on input or config. */
  readonly resolveOrigin?: (input: TInput, config?: TConfig) => string | Promise<string>;
  /** Optional inline attestation document override passed to `gate.assertOrigin`. */
  readonly attestation?: AttestationInput;
}

async function resolveAdapterOrigin<TInput, TContext>(
  toolName: string,
  origin: string | undefined,
  resolveOrigin: ((input: TInput, context?: TContext) => string | Promise<string>) | undefined,
  input: TInput,
  context?: TContext,
): Promise<string> {
  const candidate = resolveOrigin ? await resolveOrigin(input, context) : origin;
  if (typeof candidate !== "string" || candidate.trim() === "") {
    throw new TrustGateError(
      "MISSING_ORIGIN",
      `TrustGate adapter for tool '${toolName}' requires a non-empty origin`,
      "",
    );
  }
  return candidate.trim();
}

/**
 * Wraps a duck-typed LangChain tool (`{ name, description?, invoke(input, config?) }`)
 * so that TinLab origin attestation is verified before every `invoke` call.
 *
 * In `fail_closed` mode, failed verification throws {@link TrustGateError} with zero
 * calls to the wrapped tool's `invoke` method.
 */
export function createLangChainToolGate<
  TInput = unknown,
  TOutput = unknown,
  TConfig = unknown,
  TTool extends LangChainToolLike<TInput, TOutput, TConfig> = LangChainToolLike<
    TInput,
    TOutput,
    TConfig
  >,
>(
  tool: TTool & LangChainToolLike<TInput, TOutput, TConfig>,
  options: LangChainToolGateOptions<TInput, TConfig>,
): TTool {
  if (!tool || typeof tool.invoke !== "function") {
    throw new TrustGateError(
      "INVALID_TOOL",
      "createLangChainToolGate requires a tool object with an invoke(input, config?) method",
      "",
    );
  }

  const gatedInvoke = async (input: TInput, config?: TConfig): Promise<TOutput> => {
    const targetOrigin = await resolveAdapterOrigin(
      tool.name || "langchain-tool",
      options.origin,
      options.resolveOrigin,
      input,
      config,
    );
    await options.gate.assertOrigin(targetOrigin, options.attestation);
    return await tool.invoke(input, config);
  };

  return Object.assign(Object.create(Object.getPrototypeOf(tool) as object | null), tool, {
    invoke: gatedInvoke,
  }) as TTool;
}
