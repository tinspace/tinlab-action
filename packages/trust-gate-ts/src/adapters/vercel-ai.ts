import { type TrustGate, TrustGateError } from "../gate.js";
import type { AttestationInput } from "../verify.js";

/** Duck-typed Vercel AI SDK tool interface (zero runtime dependency on `ai`). */
export interface VercelAiToolLike<TArgs = unknown, TOptions = unknown, TOutput = unknown> {
  readonly description?: string;
  readonly parameters?: unknown;
  execute(args: TArgs, options?: TOptions): Promise<TOutput> | TOutput;
}

/** Configuration options for {@link createVercelAiToolGate}. */
export interface VercelAiToolGateOptions<TArgs = unknown, TOptions = unknown> {
  /** TrustGate instance enforcing fail-closed or audit-only origin attestation checks. */
  readonly gate: TrustGate;
  /** Static HTTPS origin (or loopback HTTP origin if enabled on the gate) to verify. */
  readonly origin?: string;
  /** Dynamic origin resolver invoked per tool call when origin depends on arguments or options. */
  readonly resolveOrigin?: (args: TArgs, options?: TOptions) => string | Promise<string>;
  /** Optional inline attestation document override passed to `gate.assertOrigin`. */
  readonly attestation?: AttestationInput;
}

/**
 * Wraps a duck-typed Vercel AI SDK tool (`{ description?, parameters?, execute(args, options?) }`)
 * so that TinLab origin attestation is verified before every `execute` call.
 *
 * In `fail_closed` mode, failed verification throws {@link TrustGateError} with zero
 * calls to the wrapped tool's `execute` method.
 */
export function createVercelAiToolGate<
  TArgs = unknown,
  TOptions = unknown,
  TOutput = unknown,
  TTool extends VercelAiToolLike<TArgs, TOptions, TOutput> = VercelAiToolLike<
    TArgs,
    TOptions,
    TOutput
  >,
>(
  tool: TTool & VercelAiToolLike<TArgs, TOptions, TOutput>,
  options: VercelAiToolGateOptions<TArgs, TOptions>,
): TTool {
  if (!tool || typeof tool.execute !== "function") {
    throw new TrustGateError(
      "INVALID_TOOL",
      "createVercelAiToolGate requires a tool object with an execute(args, options?) method",
      "",
    );
  }

  const gatedExecute = async (args: TArgs, execOptions?: TOptions): Promise<TOutput> => {
    const candidate = options.resolveOrigin
      ? await options.resolveOrigin(args, execOptions)
      : options.origin;
    if (typeof candidate !== "string" || candidate.trim() === "") {
      throw new TrustGateError(
        "MISSING_ORIGIN",
        "TrustGate adapter for Vercel AI tool requires a non-empty origin",
        "",
      );
    }
    await options.gate.assertOrigin(candidate.trim(), options.attestation);
    return await tool.execute(args, execOptions);
  };

  return Object.assign(Object.create(Object.getPrototypeOf(tool) as object | null), tool, {
    execute: gatedExecute,
  }) as TTool;
}
