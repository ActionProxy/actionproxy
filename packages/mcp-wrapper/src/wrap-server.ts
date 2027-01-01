import { spawn, type ChildProcessWithoutNullStreams } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import type { Readable, Writable } from 'node:stream';
import type { McpServerConfig, McpServerStdioFraming, McpWrapperConfig } from './config';

const DEFAULT_ACTIONPROXY_REQUEST_TIMEOUT_MS = 30_000;
const DEFAULT_DOWNSTREAM_REQUEST_TIMEOUT_MS = 30_000;
const DEFAULT_MAX_FRAME_BYTES = 1024 * 1024;
const DEFAULT_MAX_FRAME_HEADER_BYTES = 8 * 1024;
const DEFAULT_MAX_HTTP_RESPONSE_BYTES = 1024 * 1024;
const DEFAULT_MAX_MCP_RESULT_BYTES = 1024 * 1024;
const DEFAULT_MAX_MCP_SCHEMA_BYTES = 256 * 1024;
const DEFAULT_MAX_MCP_TOOL_LIST_BYTES = 1024 * 1024;
export const MAX_MCP_TOOLS = 1000;
const DEFAULT_CHILD_SHUTDOWN_TIMEOUT_MS = 1000;

export type JsonObject = Record<string, unknown>;
export type JsonRpcId = string | number;

export interface McpTool {
  name: string;
  description?: string;
  inputSchema?: JsonObject;
}

export interface McpCallResult {
  content: Array<{ type: 'text'; text: string } | JsonObject>;
  isError?: boolean;
  [key: string]: unknown;
}

export interface ActionProxyResultDelivery {
  byteCount: number;
  canonicalResultHash: string;
  modelVisible: true;
  version: 'actionproxy.result-delivery.v1';
}

export interface DownstreamMcpClient {
  close(): Promise<void>;
  callTool(name: string, args: JsonObject, options?: { signal?: AbortSignal }): Promise<McpCallResult>;
  listTools(): Promise<McpTool[]>;
}

export interface ActionProxyGatewayRequestOptions {
  idempotencyKey?: string;
  signal?: AbortSignal;
}

export interface HttpActionProxyGatewayOptions {
  bearerToken?: string;
  maxResponseBytes?: number;
  requestTimeoutMs?: number;
  quickstartOriginToken?: string;
  sessionId?: string;
}

export interface ActionProxySubmitResponse {
  id: string;
  status: 'submitted' | 'authorized' | 'executed' | 'pending_approval' | 'blocked' | 'rejected' | 'failed';
  decision?: 'allow' | 'require_approval' | 'deny';
  reason?: string;
  risk?: string;
  result?: unknown;
  error?: string;
  approval?: {
    id: string;
    status: 'pending' | 'approved' | 'rejected';
  };
  toolCall: ActionProxyToolCall;
}

export interface ActionProxyToolCall {
  id: string;
  toolName?: string;
  inputHash?: string;
  status: ActionProxySubmitResponse['status'];
  decision?: ActionProxySubmitResponse['decision'];
  input?: JsonObject;
  policyVersionHash?: string;
  result?: unknown;
  error?: string;
}

export interface ActionProxyGateway {
  cancelApproval(
    approvalId: string,
    input: { cancelledBy: string; reason: string },
    options?: ActionProxyGatewayRequestOptions,
  ): Promise<unknown>;
  consumeExecutionGrant(
    grantId: string,
    input: {
      input: JsonObject;
      policyVersionHash?: string;
      toolCallId: string;
      toolName: string;
    },
    options?: ActionProxyGatewayRequestOptions,
  ): Promise<unknown>;
  reportExecutionGrantOutcome(
    grantId: string,
    input:
      | {
          error?: string;
          result?: JsonObject;
          resultDelivery?: ActionProxyResultDelivery;
          status: 'cancelled' | 'failed' | 'timed_out' | 'unknown_outcome';
        }
      | {
          result?: JsonObject;
          resultDelivery?: ActionProxyResultDelivery;
          status: 'succeeded';
        },
    options?: ActionProxyGatewayRequestOptions,
  ): Promise<unknown>;
  submitToolCall(input: {
    action?: JsonObject;
    agentId: string;
    input: JsonObject;
    metadata?: JsonObject;
    reason: string;
    requestedBy: string;
    toolName: string;
  }, options?: ActionProxyGatewayRequestOptions): Promise<ActionProxySubmitResponse>;
  waitForToolCall(
    id: string,
    options: { intervalMs: number; signal?: AbortSignal; timeoutMs: number },
  ): Promise<ActionProxyToolCall>;
}

interface ToolRoute {
  downstream: DownstreamMcpClient;
  serverName: string;
  tool: McpTool;
}

export class HttpActionProxyGateway implements ActionProxyGateway {
  private readonly baseUrl: string;
  private readonly sessionId: string;

  constructor(
    baseUrl: string,
    private readonly fetchFn = fetch,
    private readonly options: HttpActionProxyGatewayOptions = {},
  ) {
    this.baseUrl = stripTrailingSlashes(baseUrl);
    this.sessionId = options.sessionId ?? randomUUID();
    if (!isUuid(this.sessionId)) {
      throw new Error('ActionProxy MCP session id must be a UUID.');
    }
  }

  async submitToolCall(
    input: Parameters<ActionProxyGateway['submitToolCall']>[0],
    options: ActionProxyGatewayRequestOptions = {},
  ): Promise<ActionProxySubmitResponse> {
    return this.request('/v1/mcp/tool-calls', {
      body: input,
      idempotencyKey: options.idempotencyKey,
      method: 'POST',
      signal: options.signal,
    });
  }

  async cancelApproval(
    approvalId: string,
    input: Parameters<ActionProxyGateway['cancelApproval']>[1],
    options: ActionProxyGatewayRequestOptions = {},
  ): Promise<unknown> {
    return this.request(`/v1/approvals/${encodeURIComponent(approvalId)}/cancel`, {
      body: input,
      method: 'POST',
      signal: options.signal,
    });
  }

  async consumeExecutionGrant(
    grantId: string,
    input: Parameters<ActionProxyGateway['consumeExecutionGrant']>[1],
    options: ActionProxyGatewayRequestOptions = {},
  ): Promise<unknown> {
    return this.request(`/v1/execution-grants/${encodeURIComponent(grantId)}/consume`, {
      body: input,
      method: 'POST',
      signal: options.signal,
    });
  }

  async reportExecutionGrantOutcome(
    grantId: string,
    input: Parameters<ActionProxyGateway['reportExecutionGrantOutcome']>[1],
    options: ActionProxyGatewayRequestOptions = {},
  ): Promise<unknown> {
    return this.request(`/v1/execution-grants/${encodeURIComponent(grantId)}/outcome`, {
      body: input,
      method: 'POST',
      signal: options.signal,
    });
  }

  async waitForToolCall(
    id: string,
    options: { intervalMs: number; signal?: AbortSignal; timeoutMs: number },
  ): Promise<ActionProxyToolCall> {
    if (!Number.isFinite(options.timeoutMs) || options.timeoutMs < 0 || options.timeoutMs > 2_147_483_647) {
      throw new RangeError('approvalTimeoutMs must be between 0 and 2147483647.');
    }
    const deadline = performance.now() + options.timeoutMs;
    const expired = () => new ApprovalWaitTimeoutError(`Timed out waiting for ActionProxy approval for tool call ${id}.`);

    while (true) {
      throwIfAborted(options.signal);
      const remaining = deadline - performance.now();
      if (remaining <= 0) throw expired();
      const toolCall = await this.request<ActionProxyToolCall>(`/v1/mcp/tool-calls/${encodeURIComponent(id)}`, {
        approvalBudget: { remaining, expired },
        signal: options.signal,
      });
      const waitMs = deadline - performance.now();
      if (waitMs <= 0) throw expired();
      if (toolCall.status !== 'pending_approval' && toolCall.status !== 'submitted') return toolCall;
      await delay(Math.min(options.intervalMs, waitMs), options.signal);
    }
  }

  private async request<T>(
    path: string,
    init: {
      approvalBudget?: { remaining: number; expired: () => ApprovalWaitTimeoutError };
      body?: unknown;
      idempotencyKey?: string;
      method?: 'GET' | 'POST';
      signal?: AbortSignal;
    } = {},
  ): Promise<T> {
    throwIfAborted(init.signal);
    const requestTimeout = this.options.requestTimeoutMs ?? DEFAULT_ACTIONPROXY_REQUEST_TIMEOUT_MS;
    const budget = init.approvalBudget;
    const timeoutMs = Math.min(requestTimeout, budget?.remaining ?? Infinity);
    const controller = new AbortController();
    const abortFromCaller = () => controller.abort(new McpRequestCancelledError('MCP request was cancelled.'));
    init.signal?.addEventListener('abort', abortFromCaller, { once: true });
    const timeout = setTimeout(() => {
      controller.abort(budget && budget.remaining <= requestTimeout
        ? budget.expired()
        : new ActionProxyRequestTimeoutError(`ActionProxy request timed out after ${timeoutMs}ms.`));
    }, timeoutMs);

    // A custom transport may ignore abort during fetch or body reads.
    const aborted = new Promise<never>((_, reject) => {
      controller.signal.addEventListener('abort', () => reject(controller.signal.reason), { once: true });
    });
    const read = async () => {
      const response = await this.fetchFn(`${this.baseUrl}${path}`, {
        body: init.body === undefined ? undefined : JSON.stringify(init.body),
        headers: {
          'content-type': 'application/json',
          ...(this.options.bearerToken ? { authorization: `Bearer ${this.options.bearerToken}` } : {}),
          ...(init.idempotencyKey ? { 'idempotency-key': init.idempotencyKey } : {}),
          ...(this.options.quickstartOriginToken
            ? {
                'X-ActionProxy-Quickstart-Origin-Token':
                  this.options.quickstartOriginToken,
              }
            : {}),
          'X-ActionProxy-MCP-Session-Id': this.sessionId,
        },
        method: init.method ?? 'GET',
        redirect: 'error',
        signal: controller.signal,
      });
      controller.signal.throwIfAborted();
      const text = await readResponseTextBounded(
        response,
        this.options.maxResponseBytes ?? DEFAULT_MAX_HTTP_RESPONSE_BYTES,
      );
      return { response, text };
    };
    let response: Response;
    let text: string;
    try {
      ({ response, text } = await Promise.race([read(), aborted]));
    } finally {
      clearTimeout(timeout);
      init.signal?.removeEventListener('abort', abortFromCaller);
    }
    let body: unknown;
    try {
      body = text ? JSON.parse(text) : undefined;
    } catch {
      throw new Error(`ActionProxy returned invalid JSON with HTTP ${response.status}.`);
    }

    if (!response.ok) {
      throw new Error(`ActionProxy request failed: ${response.status} ${text}`);
    }

    return body as T;
  }
}

function stripTrailingSlashes(value: string): string {
  let end = value.length;
  while (end > 0 && value[end - 1] === '/') {
    end -= 1;
  }
  return end === value.length ? value : value.slice(0, end);
}

export class ActionProxyMcpWrapper {
  private directCallId = 0;
  private readonly directSessionNonce = randomUUID();
  private readonly routes = new Map<string, ToolRoute>();

  constructor(
    private readonly config: McpWrapperConfig,
    private readonly downstreams: Record<string, DownstreamMcpClient>,
    private readonly actionProxy: ActionProxyGateway,
  ) {}

  async initialize(): Promise<void> {
    let toolCount = 0;
    for (const [serverName, downstream] of Object.entries(this.downstreams)) {
      const tools = validateDiscoveredMcpTools(await downstream.listTools());
      toolCount += tools.length;
      if (toolCount > MAX_MCP_TOOLS) {
        throw new McpOutputLimitError(`Downstream MCP servers exposed more than ${MAX_MCP_TOOLS} tools.`);
      }
      for (const tool of tools) {
        if (this.routes.has(tool.name)) {
          throw new Error(`Duplicate MCP tool name "${tool.name}". Rename or split downstream servers.`);
        }
        this.routes.set(tool.name, { downstream, serverName, tool });
      }
    }
    assertWrappedMcpToolListWithinLimit([...this.routes.values()].map((route) => route.tool));
  }

  listTools(): McpTool[] {
    return [...this.routes.values()].map((route) => ({
      ...route.tool,
      description: route.tool.description
        ? `${route.tool.description}\n\nWrapped by ActionProxy.`
        : 'Wrapped by ActionProxy.',
    }));
  }

  async callTool(
    name: string,
    args: JsonObject,
    options: ActionProxyGatewayRequestOptions = {},
  ): Promise<McpCallResult> {
    const route = this.routes.get(name);
    if (!route) return errorResult(`Unknown MCP tool: ${name}`);
    throwIfAborted(options.signal);
    if (!isRecord(args)) throw new Error('MCP tool arguments must be a JSON object.');
    validateJson(args);
    assertJsonWithinLimit(args, DEFAULT_MAX_FRAME_BYTES, 'MCP tool arguments');
    const idempotencyKey = options.idempotencyKey ?? mcpIdempotencyKey(
      this.directSessionNonce,
      `direct-${this.directCallId++}`,
    );
    const submitted = await this.actionProxy.submitToolCall(
      {
        action: {
          executionMode: 'external_grant',
          operation: { name, kind: operationKindFromToolName(name) },
          protocol: 'mcp',
          resources: [{ name, type: 'mcp.tool' }],
          source: { name: route.serverName, type: 'mcp_server' },
        },
        agentId: this.config.actionproxy.agentId ?? 'actionproxy-mcp-wrapper',
        input: args,
        metadata: {
          actionproxyExecution: 'external',
          source: 'mcp-wrapper',
          mcpServer: route.serverName,
          mcpTool: name,
        },
        reason: `MCP tool call ${name} from server ${route.serverName}`,
        requestedBy: this.config.actionproxy.requestedBy ?? 'mcp-host',
        toolName: name,
      },
      { idempotencyKey, signal: options.signal },
    );
    if (typeof submitted?.id !== 'string' || !submitted.id.trim() ||
        submitted.toolCall?.id !== submitted.id || submitted.status !== submitted.toolCall.status ||
        (submitted.toolCall.toolName !== undefined && submitted.toolCall.toolName !== name)) {
      return errorResult('ActionProxy returned inconsistent submission details. No downstream call was forwarded.');
    }
    const toolCallId = submitted.id;
    let finalToolCall = submitted.toolCall;
    if (submitted.status === 'pending_approval' || submitted.status === 'submitted') {
      try {
        finalToolCall = await this.actionProxy.waitForToolCall(toolCallId, {
          intervalMs: this.config.actionproxy.approvalPollIntervalMs ?? 1000,
          signal: options.signal,
          timeoutMs: this.config.actionproxy.approvalTimeoutMs ?? 120_000,
        });
      } catch (error) {
        if (
          this.config.actionproxy.cancelPendingOnAbort === true &&
          submitted.approval?.id &&
          isAbandonedApprovalWait(error, options.signal)
        ) {
          try {
            await this.actionProxy.cancelApproval(submitted.approval.id, {
              cancelledBy: this.config.actionproxy.requestedBy ?? 'actionproxy-mcp-wrapper',
              reason: options.signal?.aborted
                ? 'Upstream MCP request was cancelled before approval completed.'
                : 'Upstream MCP approval wait expired before approval completed.',
            });
          } catch {
            // A concurrent human decision may have won the race. The aborted
            // request still must not continue to downstream execution.
          }
        }
        throw error;
      }
    }

    if (finalToolCall?.id !== toolCallId || (finalToolCall.toolName !== undefined && finalToolCall.toolName !== name)) {
      return errorResult('ActionProxy returned inconsistent authorization details. No downstream call was forwarded.');
    }
    if (finalToolCall.status === 'executed') {
      return errorResult(`ActionProxy tool call ${toolCallId} already executed. No new call was forwarded.`);
    }
    if (finalToolCall.status !== 'authorized') {
      return errorResult(formatDeniedResult(finalToolCall));
    }

    throwIfAborted(options.signal);
    if (!isRecord(finalToolCall.input)) return errorResult('ActionProxy did not return the authorized arguments.');
    // Keep approved arguments separate from mutable gateway requests and cached records.
    const executionInput = structuredClone(finalToolCall.input);
    validateJson(executionInput);
    const grant = executionGrantFromResult(finalToolCall.result);
    if (!grant) {
      return errorResult('ActionProxy authorized external execution without an execution grant; downstream call was not forwarded.');
    }

    const { inputHash, policyVersionHash = grant.policyVersionHash } = finalToolCall;
    const consumeInput = { input: finalToolCall.input, policyVersionHash, toolCallId, toolName: name };
    const confirmed = (response: unknown): response is { grant: JsonObject } => {
      if (!isRecord(response) || response.ok !== true || !isRecord(response.grant)) return false;
      const evidence = response.grant;
      return evidence.id === grant.id && evidence.toolCallId === toolCallId &&
        evidence.toolName === name && typeof evidence.consumedAt === 'string' && typeof evidence.expiresAt === 'string' &&
        Date.parse(evidence.consumedAt) < Date.parse(evidence.expiresAt) &&
        typeof evidence.inputHash === 'string' && evidence.inputHash.length > 0 &&
        (inputHash === undefined || evidence.inputHash === inputHash) &&
        (policyVersionHash === undefined || evidence.policyVersionHash === policyVersionHash);
    };
    let consumedGrant: JsonObject;
    try {
      const consumed = options.signal
        ? await this.actionProxy.consumeExecutionGrant(grant.id, consumeInput, { signal: options.signal })
        : await this.actionProxy.consumeExecutionGrant(grant.id, consumeInput);
      if (!confirmed(consumed)) throw new Error('Invalid grant confirmation.');
      consumedGrant = { ...consumed.grant };
    } catch (error) {
      // A concurrent consumer might have won. We cannot report its outcome.
      return errorResult(`ActionProxy could not confirm grant ${grant.id} for action ${toolCallId}. No call was forwarded by this request. Reconcile before retrying. ${errorMessage(error)}`);
    }

    const report = async (outcome: Parameters<ActionProxyGateway['reportExecutionGrantOutcome']>[1]) => {
      const response = await this.actionProxy.reportExecutionGrantOutcome(grant.id, outcome);
      const call = isRecord(response) ? response.toolCall : undefined;
      const fields = ['consumedAt', 'expiresAt', 'inputHash', 'policyVersionHash', 'receiptId', 'receiptHash'];
      if (!confirmed(response) || fields.some((field) => response.grant[field] !== consumedGrant[field]) ||
          !isRecord(call) || call.id !== toolCallId || call.toolName !== name ||
          (call.inputHash !== undefined && call.inputHash !== consumedGrant.inputHash) ||
          (call.policyVersionHash !== undefined && call.policyVersionHash !== consumedGrant.policyVersionHash) ||
          call.status !== (outcome.status === 'succeeded' ? 'executed' : 'failed') || call.resultWithheld === true) {
        throw new Error('Invalid outcome confirmation.');
      }
    };

    if (options.signal?.aborted) {
      try {
        await report({
          error: 'MCP request was cancelled before downstream dispatch.',
          status: 'cancelled',
        });
      } catch (error) {
        return errorResult(`MCP request was cancelled and ActionProxy outcome reporting failed: ${errorMessage(error)}`);
      }
      return errorResult('MCP request was cancelled before downstream dispatch.');
    }

    let downstreamResult: McpCallResult;
    try {
      downstreamResult = options.signal
        ? await route.downstream.callTool(name, executionInput, { signal: options.signal })
        : await route.downstream.callTool(name, executionInput);
      validateMcpCallResult(downstreamResult);
      downstreamResult = normalizeMcpCallResult(downstreamResult);
    } catch (error) {
      const status = error instanceof McpRequestTimeoutError ? 'timed_out' : 'unknown_outcome';
      const recordedError = status === 'timed_out'
        ? 'Downstream MCP transport timed out after dispatch.'
        : 'Downstream MCP transport failed after dispatch.';
      try {
        await report({ error: recordedError, status });
      } catch {
        return errorResult(DOWNSTREAM_OUTCOME_REPORTING_FAILURE_MESSAGE);
      }
      return errorResult(
        status === 'timed_out' ? DOWNSTREAM_TIMEOUT_MESSAGE : DOWNSTREAM_UNKNOWN_OUTCOME_MESSAGE,
      );
    }

    const resultDelivery = resultDeliveryForMcpResult(downstreamResult);
    try {
      if (downstreamResult.isError) {
        await report({
          error: textFromMcpResult(downstreamResult) ?? 'Downstream MCP tool returned an error result.',
          result: downstreamResult,
          resultDelivery,
          status: 'failed',
        });
      } else {
        await report({
          result: downstreamResult,
          resultDelivery,
          status: 'succeeded',
        });
      }
    } catch {
      return errorResult(DOWNSTREAM_OUTCOME_REPORTING_FAILURE_MESSAGE);
    }

    return downstreamResult;
  }

  async close(): Promise<void> {
    await Promise.all(Object.values(this.downstreams).map((downstream) => downstream.close()));
  }
}

export async function createWrapperFromConfig(
  config: McpWrapperConfig,
  options: { env?: Record<string, string | undefined>; fetchFn?: typeof fetch } = {},
): Promise<ActionProxyMcpWrapper> {
  const environment = options.env ?? process.env;
  const bearerToken = resolveBearerToken(config.actionproxy.bearerTokenEnv, environment);
  const quickstartOriginToken = resolveOptionalEnvironmentSecret(
    config.actionproxy.quickstartOriginTokenEnv,
    environment,
  );
  const downstreams: Record<string, DownstreamMcpClient> = {};
  try {
    for (const [name, serverConfig] of Object.entries(config.servers)) {
      downstreams[name] = await StdioMcpClient.start(serverConfig, {
        forbiddenEnvironmentVariables: [
          config.actionproxy.bearerTokenEnv,
          config.actionproxy.quickstartOriginTokenEnv,
        ].filter((name): name is string => Boolean(name)),
        parentEnvironment: environment,
      });
    }
  } catch (error) {
    await Promise.allSettled(Object.values(downstreams).map((downstream) => downstream.close()));
    throw error;
  }
  const wrapper = new ActionProxyMcpWrapper(
    config,
    downstreams,
    new HttpActionProxyGateway(config.actionproxy.baseUrl, options.fetchFn ?? fetch, {
      bearerToken,
      quickstartOriginToken,
      requestTimeoutMs: config.actionproxy.requestTimeoutMs,
    }),
  );
  try {
    await wrapper.initialize();
  } catch (error) {
    await wrapper.close();
    throw error;
  }
  return wrapper;
}

export class StdioMcpClient implements DownstreamMcpClient {
  private constructor(
    private readonly process: ChildProcessWithoutNullStreams,
    private readonly peer: JsonRpcPeer,
    private readonly requestTimeoutMs: number,
  ) {}

  static async start(
    config: McpServerConfig,
    options: {
      forbiddenEnvironmentVariables?: string[];
      parentEnvironment?: Record<string, string | undefined>;
    } = {},
  ): Promise<StdioMcpClient> {
    const child = spawn(config.command, config.args ?? [], {
      cwd: config.cwd,
      env: leastPrivilegeChildEnvironment(
        options.parentEnvironment ?? process.env,
        config.env,
        config.envPassthrough,
        options.forbiddenEnvironmentVariables ?? [],
      ),
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    // Drain without forwarding untrusted child output or credentials to ordinary logs.
    child.stderr.resume();

    const peer = new JsonRpcPeer(
      child.stdout,
      child.stdin,
      config.stdioFraming ?? 'content-length',
      () => child.kill('SIGTERM'),
    );
    child.once('error', (error) => peer.fail(new McpTransportError(`Downstream MCP process failed: ${error.message}`)));
    child.once('exit', (code, signal) => {
      peer.fail(new McpTransportError(`Downstream MCP process exited before completing pending requests (${formatExit(code, signal)}).`));
    });
    peer.start();
    try {
      await peer.request('initialize', {
        capabilities: {},
        clientInfo: { name: 'actionproxy-mcp-wrapper', version: '0.2.1' },
        protocolVersion: '2025-06-18',
      }, { timeoutMs: config.requestTimeoutMs ?? DEFAULT_DOWNSTREAM_REQUEST_TIMEOUT_MS });
      peer.notify('notifications/initialized', {});
    } catch (error) {
      peer.fail(new McpTransportError('Downstream MCP initialization failed.'));
      child.kill('SIGTERM');
      await waitForChildExit(child, DEFAULT_CHILD_SHUTDOWN_TIMEOUT_MS);
      throw error;
    }

    return new StdioMcpClient(child, peer, config.requestTimeoutMs ?? DEFAULT_DOWNSTREAM_REQUEST_TIMEOUT_MS);
  }

  async listTools(): Promise<McpTool[]> {
    const response = await this.peer.request<{ tools?: McpTool[] }>(
      'tools/list',
      {},
      { timeoutMs: this.requestTimeoutMs },
    );
    if (!isRecord(response)) {
      throw new McpOutputLimitError('Downstream MCP server returned an invalid tools response.');
    }
    if (response.tools !== undefined && !Array.isArray(response.tools)) {
      throw new McpOutputLimitError('Downstream MCP server returned an invalid tools list.');
    }
    return (response.tools as McpTool[] | undefined) ?? [];
  }

  async callTool(name: string, args: JsonObject, options: { signal?: AbortSignal } = {}): Promise<McpCallResult> {
    const result = await this.peer.request<McpCallResult>(
      'tools/call',
      { arguments: args, name },
      { signal: options.signal, timeoutMs: this.requestTimeoutMs },
    );
    validateMcpCallResult(result);
    return result;
  }

  async close(): Promise<void> {
    this.peer.fail(new McpTransportError('Downstream MCP client closed.'));
    if (this.process.exitCode !== null || this.process.signalCode !== null) return;
    this.process.kill('SIGTERM');
    const exited = await waitForChildExit(this.process, DEFAULT_CHILD_SHUTDOWN_TIMEOUT_MS);
    if (exited || this.process.exitCode !== null || this.process.signalCode !== null) return;
    this.process.kill('SIGKILL');
    await waitForChildExit(this.process, DEFAULT_CHILD_SHUTDOWN_TIMEOUT_MS);
  }
}

export class McpJsonRpcServer {
  private readonly activeCalls = new Map<string, AbortController>();

  constructor(
    private readonly wrapper: ActionProxyMcpWrapper,
    private readonly sessionNonce: string = randomUUID(),
  ) {}

  cancelActiveCalls(): void {
    for (const controller of this.activeCalls.values()) controller.abort();
  }

  async handle(message: JsonRpcMessage): Promise<JsonRpcMessage | undefined> {
    if (!isRequest(message)) return undefined;
    if (message.method === 'notifications/cancelled') {
      const params = isRecord(message.params) ? message.params : {};
      const requestId = jsonRpcId(params.requestId);
      if (requestId !== undefined) this.activeCalls.get(typedJsonRpcId(requestId))?.abort();
      return undefined;
    }
    if (message.method.startsWith('notifications/')) return undefined;

    try {
      if (message.method === 'initialize') {
        return response(message.id, {
          capabilities: { tools: {} },
          protocolVersion: '2025-06-18',
          serverInfo: { name: 'actionproxy-mcp-wrapper', version: '0.2.1' },
        });
      }

      if (message.method === 'ping') {
        return response(message.id, {});
      }

      if (message.method === 'tools/list') {
        return response(message.id, { tools: this.wrapper.listTools() });
      }

      if (message.method === 'tools/call') {
        if (message.id === undefined || message.id === null) return undefined;
        if (message.jsonrpc !== '2.0' || jsonRpcId(message.id) === undefined) {
          return rpcError(null, -32600, 'Invalid JSON-RPC request.');
        }
        const params = isRecord(message.params) ? message.params : {};
        if (typeof params.name !== 'string' || !params.name.trim() ||
            (params.arguments !== undefined && !isRecord(params.arguments))) {
          return rpcError(message.id, -32602, 'tools/call requires a tool name and optional object arguments.');
        }
        const name = params.name;
        const args = params.arguments ?? {};
        const callKey = typedJsonRpcId(message.id);
        const controller = new AbortController();
        const previous = this.activeCalls.get(callKey);
        if (previous) {
          return rpcError(message.id, -32600, 'A request with this JSON-RPC id is already in flight.');
        }
        this.activeCalls.set(callKey, controller);
        try {
          return response(message.id, await this.wrapper.callTool(name, args, {
            idempotencyKey: mcpIdempotencyKey(this.sessionNonce, message.id),
            signal: controller.signal,
          }));
        } finally {
          this.activeCalls.delete(callKey);
        }
      }

      return rpcError(message.id, -32601, `Method not found: ${message.method}`);
    } catch (error) {
      return rpcError(message.id, -32000, error instanceof Error ? error.message : String(error));
    }
  }
}

export async function runStdioServer(
  wrapper: ActionProxyMcpWrapper,
  input: Readable = process.stdin,
  output: Writable = process.stdout,
): Promise<void> {
  const server = new McpJsonRpcServer(wrapper);
  const pending = new Set<Promise<void>>();
  let framer: JsonRpcFramer | NewlineJsonRpcFramer | undefined;
  let encode = encodeLineDelimitedJsonRpcMessage;
  let finish: () => void;
  const closed = new Promise<void>((resolve) => { finish = resolve; });
  const shutdown = () => {
    input.pause();
    server.cancelActiveCalls();
    finish();
  };
  const send = (message: JsonRpcMessage) => {
    if (output.writable) output.write(encode(message));
  };
  const receive = (chunk: Buffer) => {
    if (!chunk.length) return;
    if (!framer) {
      // A JSON-RPC object cannot begin with C. Select once, even if the
      // legacy Content-Length header arrives one byte at a time.
      if (chunk[0] === 67 || chunk[0] === 99) {
        framer = new JsonRpcFramer();
        encode = encodeJsonRpcMessage;
      } else {
        framer = new NewlineJsonRpcFramer();
      }
    }
    let messages: JsonRpcMessage[];
    try {
      messages = framer.push(chunk);
    } catch {
      send(rpcError(null, -32700, 'Invalid or oversized JSON-RPC frame.'));
      shutdown();
      return;
    }
    for (const message of messages) {
      const task = server.handle(message).then(
        (result) => { if (result) send(result); },
        () => send(rpcError(message?.id ?? null, -32000, 'MCP request failed.')),
      ).finally(() => pending.delete(task));
      pending.add(task);
    }
  };
  input.once('end', shutdown);
  input.once('close', shutdown);
  input.once('error', shutdown);
  output.once('error', shutdown);
  process.once('SIGINT', shutdown);
  process.once('SIGTERM', shutdown);
  input.on('data', receive);
  try {
    await closed;
    input.off('data', receive);
    // Let cancelled requests record their outcome before closing the child.
    await Promise.allSettled(pending);
    await wrapper.close();
  } finally {
    input.off('end', shutdown);
    input.off('close', shutdown);
    input.off('error', shutdown);
    output.off('error', shutdown);
    process.off('SIGINT', shutdown);
    process.off('SIGTERM', shutdown);
  }
}

export interface JsonRpcMessage {
  error?: unknown;
  id?: JsonRpcId | null;
  jsonrpc: '2.0';
  method?: string;
  params?: unknown;
  result?: unknown;
}

// Count retained object members while validating both wire and programmatic input.
function validateJson(value: unknown, depth = 0): number {
  if (depth > 64) throw new Error('MCP JSON nesting exceeds 64 levels.');
  if (typeof value === 'number' && (!Number.isFinite(value) || (Number.isInteger(value) && !Number.isSafeInteger(value)))) {
    throw new Error('MCP JSON number is outside the supported range.');
  }
  if (typeof value === 'string' && /[\u0000\ud800-\udfff]/u.test(value)) {
    throw new Error('MCP JSON strings cannot contain NUL or unpaired surrogates.');
  }
  if (value === null || ['string', 'number', 'boolean'].includes(typeof value)) return 0;
  let members = 0;
  if (Array.isArray(value)) {
    for (const item of value) members += validateJson(item, depth + 1);
  } else if (isRecord(value) && [Object.prototype, null].includes(Object.getPrototypeOf(value))) {
    for (const [key, item] of Object.entries(value)) {
      validateJson(key, depth);
      members += 1 + validateJson(item, depth + 1);
    }
  } else {
    throw new Error('Expected a JSON value.');
  }
  return members;
}

function parseRpcMessage(source: string): JsonRpcMessage {
  // Each colon outside a string denotes one member. JSON.parse drops earlier
  // duplicate keys, including equivalent names written with Unicode escapes.
  let members = 0;
  let quoted = false;
  for (let i = 0; i < source.length; i++) {
    if (quoted && source[i] === '\\') i++;
    else if (source[i] === '"') quoted = !quoted;
    else if (!quoted && source[i] === ':') members++;
  }
  const message = JSON.parse(source, (_key, value: unknown, context?: { source?: string }) => {
    if (value === 0 && context?.source && /^-?[0.]*[1-9]/u.test(context.source)) {
      throw new Error('MCP JSON number underflowed to zero.');
    }
    return value;
  }) as JsonRpcMessage;
  if (!isRecord(message) || validateJson(message) !== members) throw new Error('Invalid or ambiguous JSON-RPC object.');
  return message;
}

export class JsonRpcFramer {
  private buffer = Buffer.alloc(0);

  constructor(
    private readonly maxFrameBytes = DEFAULT_MAX_FRAME_BYTES,
    private readonly maxHeaderBytes = DEFAULT_MAX_FRAME_HEADER_BYTES,
  ) {}

  push(chunk: Buffer): JsonRpcMessage[] {
    this.buffer = Buffer.concat([this.buffer, chunk]);
    const messages: JsonRpcMessage[] = [];

    while (true) {
      const headerEnd = this.buffer.indexOf('\r\n\r\n');
      if (headerEnd === -1) {
        if (this.buffer.byteLength > this.maxHeaderBytes) {
          throw new McpFrameLimitError(`MCP frame header exceeds ${this.maxHeaderBytes} bytes.`);
        }
        return messages;
      }
      if (headerEnd > this.maxHeaderBytes) {
        throw new McpFrameLimitError(`MCP frame header exceeds ${this.maxHeaderBytes} bytes.`);
      }

      const header = new TextDecoder('utf-8', { fatal: true }).decode(this.buffer.subarray(0, headerEnd));
      const matches = [...header.matchAll(/^content-length:\s*(\d+)\s*$/gimu)];
      if (matches.length !== 1) throw new Error('Invalid JSON-RPC frame: exactly one Content-Length is required.');

      const length = Number(matches[0]?.[1]);
      if (!Number.isSafeInteger(length) || length < 0) throw new Error('Invalid JSON-RPC frame: invalid Content-Length.');
      if (length > this.maxFrameBytes) {
        throw new McpFrameLimitError(`MCP frame exceeds ${this.maxFrameBytes} bytes.`);
      }
      const bodyStart = headerEnd + 4;
      const bodyEnd = bodyStart + length;
      if (this.buffer.length < bodyEnd) return messages;

      const body = new TextDecoder('utf-8', { fatal: true }).decode(this.buffer.subarray(bodyStart, bodyEnd));
      messages.push(parseRpcMessage(body));
      this.buffer = this.buffer.subarray(bodyEnd);
    }
  }
}

export function encodeJsonRpcMessage(message: JsonRpcMessage): string {
  const body = JSON.stringify(message);
  return `Content-Length: ${Buffer.byteLength(body, 'utf8')}\r\n\r\n${body}`;
}

export class NewlineJsonRpcFramer {
  private buffer = '';
  private readonly decoder = new TextDecoder('utf-8', { fatal: true });

  constructor(private readonly maxFrameBytes = DEFAULT_MAX_FRAME_BYTES) {}

  push(chunk: Buffer): JsonRpcMessage[] {
    this.buffer += this.decoder.decode(chunk, { stream: true });
    const messages: JsonRpcMessage[] = [];

    while (true) {
      const lineEnd = this.buffer.indexOf('\n');
      if (lineEnd === -1) {
        if (Buffer.byteLength(this.buffer, 'utf8') > this.maxFrameBytes) {
          throw new McpFrameLimitError(`MCP newline frame exceeds ${this.maxFrameBytes} bytes.`);
        }
        return messages;
      }

      const line = this.buffer.slice(0, lineEnd);
      this.buffer = this.buffer.slice(lineEnd + 1);
      if (Buffer.byteLength(line, 'utf8') > this.maxFrameBytes) {
        throw new McpFrameLimitError(`MCP newline frame exceeds ${this.maxFrameBytes} bytes.`);
      }
      if (!line.trim()) continue;
      messages.push(parseRpcMessage(line));
    }
  }
}

export function encodeLineDelimitedJsonRpcMessage(message: JsonRpcMessage): string {
  return `${JSON.stringify(message)}\n`;
}

class JsonRpcPeer {
  private readonly framer: JsonRpcFramer | NewlineJsonRpcFramer;
  private nextId = 1;
  private readonly pending = new Map<JsonRpcId, {
    abort?: () => void;
    reject(error: Error): void;
    resolve(value: unknown): void;
    signal?: AbortSignal;
    timeout: ReturnType<typeof setTimeout>;
  }>();

  constructor(
    private readonly input: Readable,
    private readonly output: Writable,
    private readonly framing: McpServerStdioFraming = 'content-length',
    private readonly onFatal?: (error: Error) => void,
  ) {
    this.framer = framing === 'newline' ? new NewlineJsonRpcFramer() : new JsonRpcFramer();
  }

  start(): void {
    this.input.on('data', (chunk) => {
      try {
        for (const message of this.framer.push(Buffer.from(chunk))) {
          if (message.id !== undefined && message.id !== null && !message.method) {
            const pending = this.takePending(message.id);
            if (!pending) continue;
            if (message.error) pending.reject(new Error(JSON.stringify(message.error)));
            else pending.resolve(message.result);
          }
        }
      } catch (error) {
        this.fail(new McpTransportError(`Invalid downstream MCP framing: ${errorMessage(error)}`), true);
      }
    });
    this.input.once('error', (error) => this.fail(new McpTransportError(`Downstream MCP stream failed: ${error.message}`)));
    this.input.once('end', () => this.fail(new McpTransportError('Downstream MCP stream ended.')));
    this.output.once('error', (error) => this.fail(new McpTransportError(`Downstream MCP input failed: ${error.message}`), true));
  }

  notify(method: string, params: unknown): void {
    this.output.write(this.encode({ jsonrpc: '2.0', method, params }));
  }

  request<T>(
    method: string,
    params: unknown,
    options: { signal?: AbortSignal; timeoutMs?: number } = {},
  ): Promise<T> {
    const id = this.nextId++;
    const timeoutMs = options.timeoutMs ?? DEFAULT_DOWNSTREAM_REQUEST_TIMEOUT_MS;

    return new Promise<T>((resolve, reject) => {
      const abort = () => {
        const pending = this.takePending(id);
        if (!pending) return;
        this.tryNotifyCancellation(id, 'MCP host cancelled the request.');
        pending.reject(new McpRequestCancelledError(`MCP request ${method} was cancelled.`));
      };
      const timeout = setTimeout(() => {
        const pending = this.takePending(id);
        if (!pending) return;
        this.tryNotifyCancellation(id, `Request exceeded ${timeoutMs}ms.`);
        pending.reject(new McpRequestTimeoutError(`Timed out waiting for downstream MCP response to ${method}.`));
      }, timeoutMs);
      this.pending.set(id, {
        abort,
        reject,
        resolve: (value) => resolve(value as T),
        signal: options.signal,
        timeout,
      });
      if (options.signal?.aborted) {
        abort();
        return;
      }
      options.signal?.addEventListener('abort', abort, { once: true });
      try {
        this.output.write(this.encode({ id, jsonrpc: '2.0', method, params }));
      } catch (error) {
        const pending = this.takePending(id);
        pending?.reject(new McpTransportError(`Could not write downstream MCP request: ${errorMessage(error)}`));
      }
    });
  }

  fail(error: Error, fatal = false): void {
    for (const id of [...this.pending.keys()]) {
      this.takePending(id)?.reject(error);
    }
    if (fatal) this.onFatal?.(error);
  }

  private takePending(id: JsonRpcId) {
    const pending = this.pending.get(id);
    if (!pending) return undefined;
    this.pending.delete(id);
    clearTimeout(pending.timeout);
    if (pending.abort) pending.signal?.removeEventListener('abort', pending.abort);
    return pending;
  }

  private tryNotifyCancellation(requestId: JsonRpcId, reason: string): void {
    try {
      this.notify('notifications/cancelled', { reason, requestId });
    } catch {
      // The transport may already be gone; the caller still receives the terminal error.
    }
  }

  private encode(message: JsonRpcMessage): string {
    return this.framing === 'newline' ? encodeLineDelimitedJsonRpcMessage(message) : encodeJsonRpcMessage(message);
  }
}

function formatDeniedResult(toolCall: ActionProxyToolCall): string {
  if (toolCall.status === 'blocked') return 'ActionProxy blocked this MCP tool call.';
  if (toolCall.status === 'rejected') return 'ActionProxy approval was rejected.';
  if (toolCall.status === 'failed') return toolCall.error ?? 'ActionProxy failed this MCP tool call.';
  return `ActionProxy did not authorize execution. Status: ${toolCall.status}`;
}

function operationKindFromToolName(name: string): string {
  const normalized = name.toLowerCase();
  if (normalized.includes('delete') || normalized.includes('remove')) return 'delete';
  if (normalized.includes('send') || normalized.includes('email') || normalized.includes('slack')) return 'external_send';
  if (normalized.includes('search') || normalized.includes('list') || normalized.includes('get')) return 'read';
  if (normalized.includes('pay') || normalized.includes('invoice') || normalized.includes('refund')) return 'financial';
  if (normalized.includes('create') || normalized.includes('update') || normalized.includes('write')) return 'write';
  return 'custom';
}

function errorResult(text: string): McpCallResult {
  return { content: [{ text, type: 'text' }], isError: true };
}

const DOWNSTREAM_TIMEOUT_MESSAGE =
  'Downstream MCP execution timed out after dispatch. ActionProxy recorded the uncertain outcome; do not retry automatically.';
const DOWNSTREAM_UNKNOWN_OUTCOME_MESSAGE =
  'Downstream MCP execution ended without a trusted result. ActionProxy recorded the uncertain outcome; do not retry automatically.';
const DOWNSTREAM_OUTCOME_REPORTING_FAILURE_MESSAGE =
  'Downstream MCP execution ended without a trusted result, and ActionProxy outcome reporting failed. Do not retry automatically.';

export function resultDeliveryForMcpResult(result: McpCallResult): ActionProxyResultDelivery {
  const canonicalResult = canonicalJsonStringify(result);
  return {
    byteCount: Buffer.byteLength(canonicalResult, 'utf8'),
    canonicalResultHash: createHash('sha256').update(canonicalResult).digest('hex'),
    modelVisible: true,
    version: 'actionproxy.result-delivery.v1',
  };
}

function normalizeMcpCallResult(result: McpCallResult): McpCallResult {
  const serialized = JSON.stringify(result);
  const normalized = JSON.parse(serialized) as McpCallResult;
  validateMcpCallResult(normalized);
  return normalized;
}

function textFromMcpResult(result: McpCallResult): string | undefined {
  const textParts = result.content
    .filter((item): item is { text: string; type: 'text' } => isRecord(item) && item.type === 'text' && typeof item.text === 'string')
    .map((item) => item.text.trim())
    .filter(Boolean);
  return textParts.length ? textParts.join('\n') : undefined;
}

function executionGrantFromResult(result: unknown): { id: string; policyVersionHash?: string } | undefined {
  if (!isRecord(result) || !isRecord(result.grant) || typeof result.grant.id !== 'string' || !result.grant.id.trim()) return undefined;
  return {
    id: result.grant.id,
    policyVersionHash: typeof result.grant.policyVersionHash === 'string' ? result.grant.policyVersionHash : undefined,
  };
}

function response(id: JsonRpcId | null | undefined, result: unknown): JsonRpcMessage {
  return { id: id ?? null, jsonrpc: '2.0', result };
}

function rpcError(id: JsonRpcId | null | undefined, code: number, message: string): JsonRpcMessage {
  return { error: { code, message }, id: id ?? null, jsonrpc: '2.0' };
}

function isRequest(message: JsonRpcMessage): message is JsonRpcMessage & { method: string } {
  return typeof message.method === 'string';
}

function isRecord(value: unknown): value is JsonObject {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

class ActionProxyRequestTimeoutError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ActionProxyRequestTimeoutError';
  }
}

export class ApprovalWaitTimeoutError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ApprovalWaitTimeoutError';
  }
}

class McpFrameLimitError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'McpFrameLimitError';
  }
}

class McpOutputLimitError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'McpOutputLimitError';
  }
}

class McpRequestCancelledError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'McpRequestCancelledError';
  }
}

class McpRequestTimeoutError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'McpRequestTimeoutError';
  }
}

class McpTransportError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'McpTransportError';
  }
}

export function validateDiscoveredMcpTools(tools: unknown): McpTool[] {
  if (!Array.isArray(tools) || tools.length > MAX_MCP_TOOLS) {
    throw new McpOutputLimitError(`Downstream MCP servers exposed more than ${MAX_MCP_TOOLS} tools or an invalid list.`);
  }
  for (const tool of tools) validateMcpTool(tool);
  return tools as McpTool[];
}

export function assertWrappedMcpToolListWithinLimit(tools: readonly McpTool[]): void {
  assertJsonWithinLimit(
    tools.map((tool) => ({
      ...tool,
      description: tool.description
        ? `${tool.description}\n\nWrapped by ActionProxy.`
        : 'Wrapped by ActionProxy.',
    })),
    DEFAULT_MAX_MCP_TOOL_LIST_BYTES,
    'MCP tool list',
  );
}

function validateMcpTool(tool: unknown): asserts tool is McpTool {
  if (
    !isRecord(tool) ||
    typeof tool.name !== 'string' ||
    !tool.name.trim() ||
    tool.name !== tool.name.trim() ||
    Buffer.byteLength(tool.name, 'utf8') > 256 ||
    /\p{Cc}/u.test(tool.name)
  ) {
    throw new McpOutputLimitError('Downstream MCP server returned an invalid tool descriptor.');
  }
  if (tool.description !== undefined && typeof tool.description !== 'string') {
    throw new McpOutputLimitError(`Downstream MCP tool ${tool.name} has an invalid description.`);
  }
  if (tool.inputSchema !== undefined && !isRecord(tool.inputSchema)) {
    throw new McpOutputLimitError(`Downstream MCP tool ${tool.name} has an invalid input schema.`);
  }
  if (tool.inputSchema !== undefined) {
    assertJsonWithinLimit(tool.inputSchema, DEFAULT_MAX_MCP_SCHEMA_BYTES, `MCP schema for ${tool.name}`);
  }
}

function validateMcpCallResult(result: McpCallResult): void {
  if (!isRecord(result) || !Array.isArray(result.content)) {
    throw new McpOutputLimitError('Downstream MCP server returned an invalid tool result.');
  }
  if (result.isError !== undefined && typeof result.isError !== 'boolean') {
    throw new McpOutputLimitError('Downstream MCP server returned an invalid isError value.');
  }
  for (const item of result.content) {
    if (!isRecord(item)) throw new McpOutputLimitError('Downstream MCP result content must contain objects.');
    if (item.type === 'text' && typeof item.text !== 'string') {
      throw new McpOutputLimitError('Downstream MCP text content must contain text.');
    }
  }
  assertJsonWithinLimit(result, DEFAULT_MAX_MCP_RESULT_BYTES, 'MCP tool result');
}

function assertJsonWithinLimit(value: unknown, maxBytes: number, label: string): void {
  let serialized: string;
  try {
    serialized = JSON.stringify(value);
  } catch {
    throw new McpOutputLimitError(`${label} is not valid JSON.`);
  }
  if (Buffer.byteLength(serialized, 'utf8') > maxBytes) {
    throw new McpOutputLimitError(`${label} exceeds ${maxBytes} bytes.`);
  }
}

async function readResponseTextBounded(response: Response, maxBytes: number): Promise<string> {
  if (!response.body) return '';
  const reader = response.body.getReader();
  const chunks: Buffer[] = [];
  let length = 0;
  try {
    while (true) {
      const chunk = await reader.read();
      if (chunk.done) break;
      const buffer = Buffer.from(chunk.value);
      length += buffer.byteLength;
      if (length > maxBytes) {
        await reader.cancel();
        throw new McpOutputLimitError(`ActionProxy response exceeds ${maxBytes} bytes.`);
      }
      chunks.push(buffer);
    }
  } finally {
    reader.releaseLock();
  }
  return Buffer.concat(chunks, length).toString('utf8');
}

function resolveBearerToken(
  environmentVariable: string | undefined,
  environment: Record<string, string | undefined>,
): string | undefined {
  if (!environmentVariable) return undefined;
  const token = environment[environmentVariable];
  if (!token || token.length > 8192 || token.trim() !== token || /\p{Cc}/u.test(token)) {
    throw new Error(`ActionProxy bearer token environment variable ${environmentVariable} is missing or invalid.`);
  }
  return token;
}

function resolveOptionalEnvironmentSecret(
  environmentVariable: string | undefined,
  environment: Record<string, string | undefined>,
): string | undefined {
  if (!environmentVariable) return undefined;
  const value = environment[environmentVariable];
  if (value === undefined || value === '') return undefined;
  if (
    value.length > 8192 ||
    value.trim() !== value ||
    /\p{Cc}/u.test(value)
  ) {
    throw new Error(
      `Quickstart origin environment variable ${environmentVariable} is missing or invalid.`,
    );
  }
  return value;
}

function leastPrivilegeChildEnvironment(
  parent: Record<string, string | undefined>,
  explicit: Record<string, string> | undefined,
  passthrough: string[] | undefined,
  forbidden: string[],
): NodeJS.ProcessEnv {
  const inheritedNames = [
    'ComSpec',
    'HOME',
    'LANG',
    'LC_ALL',
    'PATH',
    'Path',
    'PATHEXT',
    'SystemRoot',
    'TEMP',
    'TMP',
    'TMPDIR',
    'USERPROFILE',
  ];
  const result: NodeJS.ProcessEnv = {};
  for (const name of inheritedNames) {
    if (parent[name] !== undefined) result[name] = parent[name];
  }
  const forbiddenNames = new Set(forbidden.map((name) => name.toLowerCase()));
  for (const name of passthrough ?? []) {
    if (forbiddenNames.has(name.toLowerCase())) {
      throw new Error(`Downstream MCP environment passthrough must not include ActionProxy bearer variable ${name}.`);
    }
    const parentEntry = Object.entries(parent).find(([key]) => key.toLowerCase() === name.toLowerCase());
    const value = parentEntry?.[1];
    if (value === undefined) {
      throw new Error(`Downstream MCP environment passthrough variable ${name} is not set.`);
    }
    result[name] = value;
  }
  Object.assign(result, explicit ?? {});
  for (const name of Object.keys(result)) {
    if (forbiddenNames.has(name.toLowerCase())) delete result[name];
  }
  return result;
}

function mcpIdempotencyKey(sessionNonce: string, id: JsonRpcId | string): string {
  const material = `${sessionNonce}\0${typeof id}\0${String(id)}`;
  return `mcp-stdio-v1_${createHash('sha256').update(material).digest('hex')}`;
}

function typedJsonRpcId(id: JsonRpcId): string {
  return `${typeof id}:${String(id)}`;
}

function jsonRpcId(value: unknown): JsonRpcId | undefined {
  if (typeof value === 'string') return value;
  if (typeof value === 'number' && Number.isSafeInteger(value)) return value;
  return undefined;
}

function throwIfAborted(signal: AbortSignal | undefined): void {
  if (signal?.aborted) throw new McpRequestCancelledError('MCP request was cancelled.');
}

function delay(ms: number, signal?: AbortSignal): Promise<void> {
  throwIfAborted(signal);
  return new Promise((resolve, reject) => {
    const abort = () => {
      clearTimeout(timeout);
      reject(new McpRequestCancelledError('MCP request was cancelled.'));
    };
    const timeout = setTimeout(() => {
      signal?.removeEventListener('abort', abort);
      resolve();
    }, ms);
    signal?.addEventListener('abort', abort, { once: true });
  });
}

function waitForChildExit(process: ChildProcessWithoutNullStreams, timeoutMs: number): Promise<boolean> {
  if (process.exitCode !== null || process.signalCode !== null) return Promise.resolve(true);
  return new Promise((resolve) => {
    const onExit = () => finish(true);
    const timeout = setTimeout(() => finish(false), timeoutMs);
    const finish = (exited: boolean) => {
      clearTimeout(timeout);
      process.removeListener('exit', onExit);
      resolve(exited);
    };
    process.once('exit', onExit);
  });
}

function formatExit(code: number | null, signal: NodeJS.Signals | null): string {
  if (signal) return `signal ${signal}`;
  return `code ${code ?? 'unknown'}`;
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function isAbandonedApprovalWait(error: unknown, signal: AbortSignal | undefined): boolean {
  return Boolean(
    signal?.aborted ||
      error instanceof ApprovalWaitTimeoutError ||
      error instanceof McpRequestCancelledError ||
      (error instanceof Error &&
        (error.name === 'ApprovalWaitTimeoutError' || error.name === 'McpRequestCancelledError')),
  );
}

function canonicalJsonStringify(value: unknown): string {
  if (value === null) return 'null';
  if (typeof value === 'string' || typeof value === 'boolean') return JSON.stringify(value);
  if (typeof value === 'number') return JSON.stringify(Object.is(value, -0) ? 0 : value);
  if (Array.isArray(value)) return `[${value.map((item) => canonicalJsonStringify(item)).join(',')}]`;

  const entries = Object.entries(value as JsonObject)
    .filter(([, item]) => item !== undefined)
    .sort(([left], [right]) => (left < right ? -1 : left > right ? 1 : 0));
  return `{${entries
    .map(([key, item]) => `${JSON.stringify(key)}:${canonicalJsonStringify(item)}`)
    .join(',')}}`;
}

function isUuid(value: string): boolean {
  return /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u.test(value);
}
