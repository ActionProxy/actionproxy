import { runExternalAction, type JsonObject, type RunExternalActionClient } from '@actionproxy/sdk-js';

export interface ProxyToolRunOptions<TInput extends JsonObject> {
  agentId: string;
  client: RunExternalActionClient;
  execute: (approvedInput: TInput) => Promise<void>;
  idempotencyKey: string;
  input: TInput;
  reason: string;
  requestedBy: string;
  toolName: string;
  wait?: {
    intervalMs?: number;
    timeoutMs?: number;
  };
}

export async function authorizeAndRunExternalTool<TInput extends JsonObject>(
  options: ProxyToolRunOptions<TInput>,
) {
  const { toolCall } = await runExternalAction<TInput>({
    agentId: options.agentId,
    client: options.client,
    idempotencyKey: options.idempotencyKey,
    input: options.input,
    metadata: { source: 'framework-integration-example' },
    reason: options.reason,
    requestedBy: options.requestedBy,
    toolName: options.toolName,
    wait: { intervalMs: 1000, timeoutMs: 120_000, ...options.wait },
    execute: async (approvedInput) => {
      try {
        await options.execute(approvedInput);
      } catch {
        // The SDK reports this message as an unknown outcome. Keep provider details private.
        throw new Error('Check the downstream system before considering another attempt.');
      }
      return { completed: true };
    },
  });

  // Only the status and reference belong in the framework's tool response.
  return { status: toolCall.status, toolCallId: toolCall.id };
}
