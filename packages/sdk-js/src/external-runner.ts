import { ActionProxyApiError, assertConsumedGrant, assertReportedOutcome } from './client';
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
  const { client, execute, idempotencyKey, toolName } = input;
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
    toolName,
  };
  const submitted = idempotencyKey === undefined
    ? await client.submitToolCall<TInput>(request)
    : await client.submitToolCall<TInput>(request, { idempotencyKey });
  if (
    typeof submitted?.id !== 'string' || !submitted.id.trim() ||
    submitted.toolCall?.id !== submitted.id || submitted.toolCall.toolName !== toolName ||
    submitted.status !== submitted.toolCall.status
  ) {
    throw new ActionProxyExternalActionError(`ActionProxy returned an inconsistent submission for ${toolName}.`);
  }
  const resolved = submitted.toolCall.status === 'executed'
    ? submitted.toolCall
    : await client.waitForToolCall<TInput>(submitted.id, {
        ...input.wait,
        until: [...(input.wait?.until ?? ['authorized', 'blocked', 'rejected', 'failed'] as const), 'executed'],
      });

  if (resolved?.id !== submitted.id || resolved.toolName !== toolName || !isRecord(resolved.input)) {
    throw new ActionProxyExternalActionError(`ActionProxy returned an inconsistent tool call for action ${submitted.id}.`);
  }
  if (resolved.status === 'executed' && idempotencyKey !== undefined) {
    throw new ActionProxyReplayError(resolved);
  }
  if (resolved.status !== 'authorized') {
    throw new ActionProxyExternalActionError(
      `ActionProxy did not authorize ${toolName}. Final status: ${resolved.status}.`,
      resolved,
    );
  }

  // Custom clients can reuse cached records or mutate their request object.
  // Keep the callback's arguments independent across the consumption await.
  const finalToolCall = { ...resolved, input: structuredClone(resolved.input) };
  const grant = grantFromToolCall(finalToolCall);
  if (!grant) {
    throw new ActionProxyExternalActionError(`ActionProxy authorized ${toolName} without an execution grant.`, finalToolCall);
  }

  const binding = {
    policyVersionHash: finalToolCall.policyVersionHash,
    toolCallId: finalToolCall.id,
    toolName,
  };
  let consumed: ConsumeExecutionGrantResponse;
  try {
    consumed = await client.consumeExecutionGrant<TInput>(grant.id, { ...binding, input: resolved.input });
    assertConsumedGrant(consumed, grant.id, { ...binding, inputHash: finalToolCall.inputHash });
  } catch (error) {
    // Keep explicit gateway rejections (including replay conflicts) inspectable.
    if (error instanceof ActionProxyApiError && error.status >= 400 && error.status < 500) throw error;
    throw new ActionProxyExternalActionError(
      `Could not confirm consumption of grant ${grant.id} for action ${finalToolCall.id}. The callback did not run. Reconcile before retrying.`,
      finalToolCall,
      error,
    );
  }

  const consumedGrant = { ...consumed.grant };
  let result: TResult;
  try {
    result = await execute(finalToolCall.input, { consumed, toolCall: finalToolCall });
  } catch (error) {
    const message = `Downstream outcome is unknown for action ${finalToolCall.id}, grant ${grant.id}.`;
    let reported: ReportExecutionGrantOutcomeResponse<TInput>;
    try {
      reported = await client.reportExecutionGrantOutcome<TInput>(grant.id, {
        error: error instanceof Error ? error.message : String(error),
        status: 'unknown_outcome',
      });
      assertReportedOutcome(reported, grant.id, 'unknown_outcome', consumedGrant);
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
      reported.toolCall,
      error,
      { grantId: grant.id, downstreamStatus: 'unknown_outcome', reportConfirmed: true },
    );
  }

  let outcome: ReportExecutionGrantOutcomeResponse<TInput>;
  try {
    outcome = await client.reportExecutionGrantOutcome<TInput>(grant.id, {
      result,
      status: 'succeeded',
    });
    assertReportedOutcome(outcome, grant.id, 'succeeded', consumedGrant);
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
  if (!isRecord(grant) || typeof grant.id !== 'string' || !grant.id.trim()) return undefined;
  return { id: grant.id };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}
