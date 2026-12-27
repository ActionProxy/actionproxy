import type {
  ActionProxyClientOptions,
  ActionProxyFetch,
  ApprovalRecord,
  AuditExportResponse,
  AuditEvent,
  ApproveApprovalInput,
  CancelApprovalInput,
  ConsumeExecutionGrantInput,
  ConsumeExecutionGrantResponse,
  ExecutionGrant,
  ExportAuditEventsOptions,
  JsonObject,
  ListAuditEventsOptions,
  ListToolCallsOptions,
  RejectApprovalInput,
  ReportExecutionGrantOutcomeInput,
  ReportExecutionGrantOutcomeResponse,
  RemediationPlan,
  SubmitRemediationInput,
  SubmitRemediationResponse,
  SubmitToolCallInput,
  SubmitToolCallOptions,
  SubmitToolCallResponse,
  ToolCallRecord,
  ToolCallStatus,
  WaitForToolCallOptions,
} from './types';
import type { ExecutionAttemptRecordV1, PolicyDecisionTraceV1 } from './contracts';

const DEFAULT_TERMINAL_STATUSES: ToolCallStatus[] = ['authorized', 'executed', 'blocked', 'rejected', 'failed'];
const DEFAULT_POLL_INTERVAL_MS = 500;
const DEFAULT_TIMEOUT_MS = 30_000;

export class ActionProxyApiError extends Error {
  constructor(
    message: string,
    readonly status: number,
    readonly body: unknown,
  ) {
    super(message);
    this.name = 'ActionProxyApiError';
  }
}

export class ActionProxyWaitTimeoutError extends Error {
  constructor(readonly toolCallId: string, readonly lastStatus?: ToolCallStatus) {
    super(`Timed out waiting for ActionProxy tool call ${toolCallId}. Last status: ${lastStatus ?? 'unavailable'}. Inspect this action before retrying.`);
    this.name = 'ActionProxyWaitTimeoutError';
  }
}

export class ActionProxyClient {
  private readonly baseUrl: string;
  private readonly fetchFn: ActionProxyFetch;

  constructor(private readonly options: ActionProxyClientOptions) {
    if (!options.baseUrl.trim()) {
      throw new Error('ActionProxy baseUrl is required.');
    }

    this.baseUrl = stripTrailingSlashes(options.baseUrl);
    this.fetchFn = options.fetch ?? getGlobalFetch();
  }

  async submitToolCall<TInput extends JsonObject = JsonObject>(
    input: SubmitToolCallInput<TInput>,
    options: SubmitToolCallOptions = {},
  ): Promise<SubmitToolCallResponse<TInput>> {
    return this.request<SubmitToolCallResponse<TInput>>('/v1/tool-calls', {
      body: input,
      headers: idempotencyHeaders(options.idempotencyKey),
      method: 'POST',
    });
  }

  async getToolCall<TInput extends JsonObject = JsonObject>(id: string, signal?: AbortSignal): Promise<ToolCallRecord<TInput>> {
    return this.request<ToolCallRecord<TInput>>(`/v1/tool-calls/${encodeURIComponent(id)}`, { signal });
  }

  async listToolCalls<TInput extends JsonObject = JsonObject>(
    options: ListToolCallsOptions = {},
  ): Promise<ToolCallRecord<TInput>[]> {
    const query = new URLSearchParams();
    if (options.decision) query.set('decision', options.decision);
    if (options.limit !== undefined) query.set('limit', String(options.limit));
    if (options.runId) query.set('runId', options.runId);
    if (options.sessionId) query.set('sessionId', options.sessionId);
    if (options.status) query.set('status', options.status);
    if (options.toolName) query.set('toolName', options.toolName);

    const suffix = query.size > 0 ? `?${query.toString()}` : '';
    const response = await this.request<{ toolCalls: ToolCallRecord<TInput>[] }>(`/v1/tool-calls${suffix}`);
    return response.toolCalls;
  }

  async listAuditEvents(options: ListAuditEventsOptions = {}): Promise<AuditEvent[]> {
    const query = new URLSearchParams();
    if (options.from) query.set('from', options.from);
    if (options.limit !== undefined) query.set('limit', String(options.limit));
    if (options.to) query.set('to', options.to);
    if (options.toolCallId) query.set('toolCallId', options.toolCallId);

    const suffix = query.size > 0 ? `?${query.toString()}` : '';
    const response = await this.request<{ events: AuditEvent[] }>(`/v1/audit${suffix}`);
    return response.events;
  }

  async exportAuditEvents(options: ExportAuditEventsOptions = {}): Promise<AuditExportResponse> {
    const query = new URLSearchParams();
    if (options.from) query.set('from', options.from);
    if (options.to) query.set('to', options.to);
    if (options.toolCallId) query.set('toolCallId', options.toolCallId);

    const suffix = query.size > 0 ? `?${query.toString()}` : '';
    return this.request<AuditExportResponse>(`/v1/audit/export${suffix}`);
  }

  async getDecisionTrace(id: string): Promise<PolicyDecisionTraceV1> {
    return this.request<PolicyDecisionTraceV1>(
      `/v1/tool-calls/${encodeURIComponent(id)}/decision-trace`,
    );
  }

  async listExecutionAttempts(id: string): Promise<ExecutionAttemptRecordV1[]> {
    const response = await this.request<{ attempts: ExecutionAttemptRecordV1[] }>(
      `/v1/tool-calls/${encodeURIComponent(id)}/execution-attempts`,
    );
    return response.attempts;
  }

  async listPendingApprovals<TInput extends JsonObject = JsonObject>(): Promise<ApprovalRecord<TInput>[]> {
    const response = await this.request<{ approvals: ApprovalRecord<TInput>[] }>('/v1/approvals/pending');
    return response.approvals;
  }

  async approveApproval<TInput extends JsonObject = JsonObject>(
    approvalId: string,
    input: ApproveApprovalInput<TInput>,
  ): Promise<{ approval: ApprovalRecord<TInput>; toolCall: ToolCallRecord<TInput> }> {
    return this.request(`/v1/approvals/${encodeURIComponent(approvalId)}/approve`, {
      body: input,
      method: 'POST',
    });
  }

  async rejectApproval<TInput extends JsonObject = JsonObject>(
    approvalId: string,
    input: RejectApprovalInput,
  ): Promise<{ approval: ApprovalRecord<TInput>; toolCall: ToolCallRecord<TInput> }> {
    return this.request(`/v1/approvals/${encodeURIComponent(approvalId)}/reject`, {
      body: input,
      method: 'POST',
    });
  }

  async cancelApproval<TInput extends JsonObject = JsonObject>(
    approvalId: string,
    input: CancelApprovalInput,
  ): Promise<{ approval: ApprovalRecord<TInput>; toolCall: ToolCallRecord<TInput> }> {
    return this.request(`/v1/approvals/${encodeURIComponent(approvalId)}/cancel`, {
      body: input,
      method: 'POST',
    });
  }

  async consumeExecutionGrant<TInput extends JsonObject = JsonObject>(
    grantId: string,
    input: ConsumeExecutionGrantInput<TInput>,
  ): Promise<ConsumeExecutionGrantResponse> {
    const response = await this.request<ConsumeExecutionGrantResponse>(`/v1/execution-grants/${encodeURIComponent(grantId)}/consume`, {
      body: input,
      method: 'POST',
    });
    assertConsumedGrant(response, grantId, input);
    return response;
  }

  async reportExecutionGrantOutcome<TInput extends JsonObject = JsonObject>(
    grantId: string,
    input: ReportExecutionGrantOutcomeInput,
  ): Promise<ReportExecutionGrantOutcomeResponse<TInput>> {
    const response = await this.request<ReportExecutionGrantOutcomeResponse<TInput>>(`/v1/execution-grants/${encodeURIComponent(grantId)}/outcome`, {
      body: input,
      method: 'POST',
    });
    assertReportedOutcome(response, grantId, input.status);
    return response;
  }

  async getRemediationPlan<TInput extends JsonObject = JsonObject>(toolCallId: string): Promise<RemediationPlan<TInput>> {
    return this.request<RemediationPlan<TInput>>(`/v1/tool-calls/${encodeURIComponent(toolCallId)}/remediation-plan`);
  }

  async submitRemediation<TInput extends JsonObject = JsonObject>(
    toolCallId: string,
    input: SubmitRemediationInput<TInput> = {},
  ): Promise<SubmitRemediationResponse<TInput>> {
    return this.request(`/v1/tool-calls/${encodeURIComponent(toolCallId)}/remediation`, {
      body: input,
      method: 'POST',
    });
  }

  async waitForToolCall<TInput extends JsonObject = JsonObject>(
    id: string,
    options: WaitForToolCallOptions = {},
  ): Promise<ToolCallRecord<TInput>> {
    const intervalMs = options.intervalMs ?? DEFAULT_POLL_INTERVAL_MS;
    const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    const terminalStatuses = new Set(options.until ?? DEFAULT_TERMINAL_STATUSES);
    if (!Number.isFinite(timeoutMs) || timeoutMs < 0 || timeoutMs > 2_147_483_647) {
      throw new RangeError('timeoutMs must be between 0 and 2147483647.');
    }
    const deadline = performance.now() + timeoutMs;
    const controller = new AbortController();
    let lastStatus: ToolCallStatus | undefined;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const timedOut = new Promise<never>((_, reject) => {
      timer = setTimeout(() => {
        const error = new ActionProxyWaitTimeoutError(id, lastStatus);
        reject(error);
        controller.abort(error);
      }, timeoutMs);
    });

    // Custom fetch implementations can ignore abort. Never accept a late
    // authorization or issue a follow-up poll after the deadline.
    const poll = async () => {
      while (!controller.signal.aborted && performance.now() < deadline) {
        const toolCall = await this.getToolCall<TInput>(id, controller.signal);
        const remaining = deadline - performance.now();
        if (controller.signal.aborted || remaining <= 0) break;
        lastStatus = toolCall.status;
        if (terminalStatuses.has(lastStatus)) return toolCall;
        await delay(Math.min(intervalMs, remaining));
      }
      throw new ActionProxyWaitTimeoutError(id, lastStatus);
    };
    try {
      return await Promise.race([poll(), timedOut]);
    } finally {
      clearTimeout(timer);
    }
  }

  private async request<T>(
    path: string,
    init: {
      body?: unknown;
      headers?: Record<string, string>;
      method?: 'GET' | 'POST';
      signal?: AbortSignal;
    } = {},
  ): Promise<T> {
    const response = await this.fetchFn(`${this.baseUrl}${path}`, {
      body: init.body === undefined ? undefined : JSON.stringify(init.body),
      headers: this.headers(init.headers),
      method: init.method ?? 'GET',
      ...(init.signal ? { signal: init.signal } : {}),
    });
    const text = await response.text();
    const body = parseBody(text);

    if (!response.ok) {
      throw new ActionProxyApiError(formatErrorMessage(response.status, body, text), response.status, body);
    }

    return body as T;
  }

  private headers(additional: Record<string, string> = {}): Record<string, string> {
    return {
      'content-type': 'application/json',
      ...(this.options.apiKey ? { authorization: `Bearer ${this.options.apiKey}` } : {}),
      ...additional,
    };
  }
}

// Successful HTTP status alone does not confirm a grant. The runner also
// checks these bindings when the caller supplies its own client.
export function assertConsumedGrant(
  response: ConsumeExecutionGrantResponse,
  grantId: string,
  expected: { toolCallId: string; toolName: string; policyVersionHash?: string; inputHash?: string },
): void {
  const grant = response?.grant;
  if (
    response?.ok !== true ||
    grant?.id !== grantId ||
    grant.toolCallId !== expected.toolCallId ||
    grant.toolName !== expected.toolName ||
    typeof grant.consumedAt !== 'string' ||
    typeof grant.expiresAt !== 'string' ||
    !(Date.parse(grant.consumedAt) < Date.parse(grant.expiresAt)) ||
    typeof grant.inputHash !== 'string' || !grant.inputHash ||
    (expected.inputHash !== undefined && grant.inputHash !== expected.inputHash) ||
    (expected.policyVersionHash !== undefined && grant.policyVersionHash !== expected.policyVersionHash)
  ) {
    throw new Error(`ActionProxy did not confirm consumption of grant ${grantId} for action ${expected.toolCallId}. Stop and reconcile before retrying.`);
  }
}

export function assertReportedOutcome(
  response: ReportExecutionGrantOutcomeResponse,
  grantId: string,
  status: ReportExecutionGrantOutcomeInput['status'],
  consumed?: ExecutionGrant,
): void {
  const call = response?.toolCall;
  if (
    !call || typeof call.id !== 'string' || !call.id ||
    typeof call.toolName !== 'string' || !call.toolName ||
    call.status !== (status === 'succeeded' ? 'executed' : 'failed') ||
    (consumed && (
      call.id !== consumed.toolCallId || call.toolName !== consumed.toolName ||
      response.grant?.inputHash !== consumed.inputHash ||
      response.grant.policyVersionHash !== consumed.policyVersionHash ||
      response.grant.consumedAt !== consumed.consumedAt ||
      response.grant.expiresAt !== consumed.expiresAt ||
      response.grant.receiptId !== consumed.receiptId ||
      response.grant.receiptHash !== consumed.receiptHash
    ))
  ) {
    throw new Error(`ActionProxy did not confirm the outcome of grant ${grantId}. Reconcile before retrying.`);
  }
  assertConsumedGrant(response, grantId, {
    toolCallId: call.id,
    toolName: call.toolName,
    inputHash: call.inputHash,
    policyVersionHash: call.policyVersionHash,
  });
}

function idempotencyHeaders(idempotencyKey: string | undefined): Record<string, string> {
  if (idempotencyKey === undefined) return {};
  if (
    idempotencyKey.length === 0 ||
    idempotencyKey.trim() !== idempotencyKey ||
    /\p{Cc}/u.test(idempotencyKey)
  ) {
    throw new Error('ActionProxy idempotencyKey must be a non-empty, header-safe string.');
  }
  return { 'idempotency-key': idempotencyKey };
}

function stripTrailingSlashes(value: string): string {
  let end = value.length;
  while (end > 0 && value[end - 1] === '/') {
    end -= 1;
  }
  return end === value.length ? value : value.slice(0, end);
}

function getGlobalFetch(): ActionProxyFetch {
  if (typeof fetch !== 'function') {
    throw new Error('No global fetch implementation is available. Pass fetch in ActionProxyClient options.');
  }

  return fetch as ActionProxyFetch;
}

function parseBody(text: string): unknown {
  if (!text) return undefined;

  try {
    return JSON.parse(text) as unknown;
  } catch {
    return text;
  }
}

function formatErrorMessage(status: number, body: unknown, fallback: string): string {
  if (isErrorBody(body)) {
    return `ActionProxy request failed: ${status} ${body.error}`;
  }

  return `ActionProxy request failed: ${status}${fallback ? ` ${fallback}` : ''}`;
}

function isErrorBody(value: unknown): value is { error: string } {
  return typeof value === 'object' && value !== null && 'error' in value && typeof value.error === 'string';
}

function delay(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}
