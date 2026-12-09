import { type TrustGate, TrustGateError } from "../gate.js";
import type { AttestationInput } from "../verify.js";

/** Duck-typed OpenAI Agents SDK tool interface (zero runtime dependency on `@openai/agents`). */
export interface OpenAiAgentsToolLike<
  TArgs = unknown,
  TContext = unknown,
  TOutput = unknown,
  TInvokeOutput = TOutput,
> {
  readonly name: string;
  readonly description?: string;
  execute?: (args: TArgs, ctx?: TContext) => Promise<TOutput> | TOutput;
  onInvokeTool?: (ctx: TContext, input: TArgs) => Promise<TInvokeOutput> | TInvokeOutput;
}

/** Configuration options for {@link createOpenAiAgentsToolGate}. */
export interface OpenAiAgentsToolGateOptions<TArgs = unknown, TContext = unknown> {
  /** TrustGate instance enforcing fail-closed or audit-only origin attestation checks. */
  readonly gate: TrustGate;
  /** Static HTTPS origin (or loopback HTTP origin if enabled on the gate) to verify. */
  readonly origin?: string;
  /** Dynamic origin resolver invoked per tool call when origin depends on arguments or context. */
  readonly resolveOrigin?: (args: TArgs, ctx?: TContext) => string | Promise<string>;
  /** Optional inline attestation document override passed to `gate.assertOrigin`. */
  readonly attestation?: AttestationInput;
}

async function resolveToolOrigin<TArgs, TContext>(
  toolName: string,
  options: OpenAiAgentsToolGateOptions<TArgs, TContext>,
  args: TArgs,
  ctx?: TContext,
): Promise<string> {
  const candidate = options.resolveOrigin
    ? await options.resolveOrigin(args, ctx)
    : options.origin;
  if (typeof candidate !== "string" || candidate.trim() === "") {
    throw new TrustGateError(
      "MISSING_ORIGIN",
      `TrustGate adapter for OpenAI Agents tool '${toolName}' requires a non-empty origin`,
      "",
    );
  }
  return candidate.trim();
}

/**
 * Wraps a duck-typed OpenAI Agents tool (`{ name, execute?(args, ctx?), onInvokeTool?(ctx, input) }`)
 * so that TinLab origin attestation is verified before tool execution.
 *
 * In `fail_closed` mode, failed verification throws {@link TrustGateError} with zero
 * calls to `execute` or `onInvokeTool`.
 */
export function createOpenAiAgentsToolGate<
  TArgs = unknown,
  TContext = unknown,
  TOutput = unknown,
  TInvokeOutput = TOutput,
  TTool extends OpenAiAgentsToolLike<TArgs, TContext, TOutput, TInvokeOutput> = OpenAiAgentsToolLike<
    TArgs,
    TContext,
    TOutput,
    TInvokeOutput
  >,
>(
  tool: TTool & OpenAiAgentsToolLike<TArgs, TContext, TOutput, TInvokeOutput>,
  options: OpenAiAgentsToolGateOptions<TArgs, TContext>,
): TTool {
  const hasExecute = typeof tool?.execute === "function";
  const hasOnInvoke = typeof tool?.onInvokeTool === "function";
  if (!tool || (!hasExecute && !hasOnInvoke)) {
    throw new TrustGateError(
      "INVALID_TOOL",
      "createOpenAiAgentsToolGate requires a tool with an execute(...) or onInvokeTool(...) function",
      "",
    );
  }

  const overrides: Partial<OpenAiAgentsToolLike<TArgs, TContext, TOutput, TInvokeOutput>> = {};

  if (hasExecute) {
    const origExecute = tool.execute!;
    overrides.execute = async (args: TArgs, ctx?: TContext): Promise<TOutput> => {
      const targetOrigin = await resolveToolOrigin(
        tool.name || "openai-agents-tool",
        options,
        args,
        ctx,
      );
      await options.gate.assertOrigin(targetOrigin, options.attestation);
      return await origExecute.call(tool, args, ctx);
    };
  }

  if (hasOnInvoke) {
    const origOnInvoke = tool.onInvokeTool!;
    overrides.onInvokeTool = async (ctx: TContext, input: TArgs): Promise<TInvokeOutput> => {
      const targetOrigin = await resolveToolOrigin(
        tool.name || "openai-agents-tool",
        options,
        input,
        ctx,
      );
      await options.gate.assertOrigin(targetOrigin, options.attestation);
      return await origOnInvoke.call(tool, ctx, input);
    };
  }

  return Object.assign(
    Object.create(Object.getPrototypeOf(tool) as object | null),
    tool,
    overrides,
  ) as TTool;
}
