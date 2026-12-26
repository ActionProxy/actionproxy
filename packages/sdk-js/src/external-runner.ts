import type {
  ConsumeExecutionGrantResponse,
  JsonObject,
  ReportExecutionGrantOutcomeResponse,
  RunExternalActionInput,
  RunExternalActionResult,
  SubmitToolCallInput,
  ToolCallRecord,
} from './types';

export class ActionProxyExternalActionError extends Error {
  constructor(
    message: string,
    readonly toolCall?: ToolCallRecord,
    readonly causeError?: unknown,
    readonly execution?: {
      grantId: string;
      downstreamStatus: 'succeeded' | 'unknown_outcome';
      reportConfirmed: boolean;
      reportingError?: unknown;
    },
  ) {
    super(message, { cause: causeError });
    this.name = 'ActionProxyExternalActionError';
  }
}

/** A completed replay has no new consumption or outcome evidence. */
export class ActionProxyReplayError extends ActionProxyExternalActionError {
  readonly storedResult?: JsonObject;

  constructor(toolCall: ToolCallRecord) {
    super(`ActionProxy tool call ${toolCall.id} already executed. No new execution was attempted.`, toolCall);
    this.name = 'ActionProxyReplayError';
    if (!toolCall.resultWithheld && isRecord(toolCall.result) && isRecord(toolCall.result.externalExecutionOutcome)) {
      this.storedResult = toolCall.result.externalExecutionOutcome;
    }
  }
}

export async function runExternalAction<TInput extends JsonObject = JsonObject, TResult extends JsonObject = JsonObject>(
  input: RunExternalActionInput<TInput, TResult>,
): Promise<RunExternalActionResult<TInput, TResult>> {
  const request: SubmitToolCallInput<TInput> = {
    action: {
      ...(input.action ?? {}),
      executionMode: input.action?.executionMode ?? 'external_grant',
    },
    agentId: input.agentId,
    input: input.input,
    metadata: {
      ...(input.metadata ?? {}),
      actionproxyExecution: input.metadata?.actionproxyExecution ?? 'external',
    },
    reason: input.reason,
    requestedBy: input.requestedBy,
    toolName: input.toolName,
  };
  const submitted = input.idempotencyKey === undefined
    ? await input.client.submitToolCall<TInput>(request)
    : await input.client.submitToolCall<TInput>(request, { idempotencyKey: input.idempotencyKey });
  const finalToolCall = submitted.toolCall.status === 'executed'
    ? submitted.toolCall
    : await input.client.waitForToolCall<TInput>(submitted.id, {
        ...input.wait,
        until: [...(input.wait?.until ?? ['authorized', 'blocked', 'rejected', 'failed'] as const), 'executed'],
      });

  if (finalToolCall.status === 'executed' && input.idempotencyKey !== undefined) {
    throw new ActionProxyReplayError(finalToolCall);
  }
  if (finalToolCall.status !== 'authorized') {
    throw new ActionProxyExternalActionError(
      `ActionProxy did not authorize ${input.toolName}. Final status: ${finalToolCall.status}.`,
      finalToolCall,
    );
  }

  const grant = grantFromToolCall(finalToolCall);
  if (!grant) {
    throw new ActionProxyExternalActionError(`ActionProxy authorized ${input.toolName} without an execution grant.`, finalToolCall);
  }

  const consumed = await input.client.consumeExecutionGrant<TInput>(grant.id, {
    input: finalToolCall.input,
    policyVersionHash: finalToolCall.policyVersionHash,
    toolCallId: finalToolCall.id,
    toolName: finalToolCall.toolName,
  });

  let result: TResult;
  try {
    result = await input.execute(finalToolCall.input, { consumed, toolCall: finalToolCall });
  } catch (error) {
    const message = `Downstream outcome is unknown for action ${finalToolCall.id}, grant ${grant.id}.`;
    try {
      await input.client.reportExecutionGrantOutcome<TInput>(grant.id, {
        error: error instanceof Error ? error.message : String(error),
        status: 'unknown_outcome',
      });
    } catch (reportingError) {
      throw new ActionProxyExternalActionError(
        `${message} Outcome reporting also failed. Reconcile before retrying.`,
        finalToolCall,
        error,
        { grantId: grant.id, downstreamStatus: 'unknown_outcome', reportConfirmed: false, reportingError },
      );
    }
    throw new ActionProxyExternalActionError(
      `${message} Reconcile before retrying.`,
      finalToolCall,
      error,
      { grantId: grant.id, downstreamStatus: 'unknown_outcome', reportConfirmed: true },
    );
  }

  let outcome: ReportExecutionGrantOutcomeResponse<TInput>;
  try {
    outcome = await input.client.reportExecutionGrantOutcome<TInput>(grant.id, {
      result,
      status: 'succeeded',
    });
  } catch (reportingError) {
    throw new ActionProxyExternalActionError(
      `The callback succeeded for action ${finalToolCall.id}, grant ${grant.id}, but outcome reporting failed. Do not repeat the effect. Reconcile the action with the downstream system.`,
      finalToolCall,
      reportingError,
      { grantId: grant.id, downstreamStatus: 'succeeded', reportConfirmed: false, reportingError },
    );
  }
  return {
    consumed,
    outcome,
    result,
    submitted,
    toolCall: outcome.toolCall,
  };
}

function grantFromToolCall(toolCall: ToolCallRecord): { id: string } | undefined {
  const result = toolCall.result;
  if (!isRecord(result)) return undefined;
  const grant = result.grant;
  if (!isRecord(grant) || typeof grant.id !== 'string') return undefined;
  return { id: grant.id };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}
