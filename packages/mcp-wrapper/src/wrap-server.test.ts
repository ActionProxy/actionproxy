import fs from 'node:fs';
import { createHash } from 'node:crypto';
import os from 'node:os';
import path from 'node:path';
import { PassThrough } from 'node:stream';
import { describe, expect, it, vi } from 'vitest';
import {
  ActionProxyMcpWrapper,
  HttpActionProxyGateway,
  JsonRpcFramer,
  McpJsonRpcServer,
  NewlineJsonRpcFramer,
  StdioMcpClient,
  createWrapperFromConfig,
  encodeLineDelimitedJsonRpcMessage,
  encodeJsonRpcMessage,
  resultDeliveryForMcpResult,
  runStdioServer,
  type ActionProxyGateway,
  type ActionProxySubmitResponse,
  type DownstreamMcpClient,
} from './wrap-server';
import type { McpWrapperConfig } from './config';

function config(): McpWrapperConfig {
  return {
    actionproxy: {
      approvalPollIntervalMs: 0,
      approvalTimeoutMs: 100,
      baseUrl: 'http://localhost:8787',
      requestedBy: 'dev@example.com',
    },
    servers: {
      demo: { command: 'node' },
    },
  };
}

function submitted(status: ActionProxySubmitResponse['status'], id = `toolcall_${status}`): ActionProxySubmitResponse {
  const input = { query: 'refund' };
  return {
    approval: status === 'pending_approval'
      ? { id: `approval_${id}`, status: 'pending' }
      : undefined,
    decision: status === 'blocked' ? 'deny' : status === 'pending_approval' ? 'require_approval' : 'allow',
    id,
    status,
    toolCall: {
      id,
      input,
      policyVersionHash: 'policy_hash_1',
      result: status === 'authorized' ? grantResult(id) : undefined,
      status,
    },
  };
}

function authorizedToolCall(id: string, input: Record<string, unknown>) {
  return {
    id,
    input,
    policyVersionHash: 'policy_hash_1',
    result: grantResult(id),
    status: 'authorized' as const,
  };
}

function grantResult(toolCallId: string) {
  return {
    externalExecution: true,
    grant: {
      id: `grant_${toolCallId}`,
      policyVersionHash: 'policy_hash_1',
    },
    ok: true,
  };
}

function fakeDownstream(): DownstreamMcpClient {
  return {
    callTool: vi.fn(async (name, args) => ({
      content: [{ text: JSON.stringify({ args, name, ok: true }), type: 'text' }],
    })),
    close: vi.fn(async () => undefined),
    listTools: vi.fn(async () => [
      {
        description: 'Search docs',
        inputSchema: { properties: { query: { type: 'string' } }, type: 'object' },
        name: 'docs.search',
      },
      {
        description: 'Send email',
        inputSchema: { properties: { to: { type: 'string' } }, type: 'object' },
        name: 'gmail.send_email',
      },
    ]),
  };
}

describe('MCP conformance fixture', () => {
  it('pins the frozen contract vocabulary and closed scenario corpus', () => {
    const fixturePath = path.resolve(process.cwd(), '../../fixtures/contracts/mcp-conformance-v1.json');
    const fixture = JSON.parse(fs.readFileSync(fixturePath, 'utf8')) as {
      authoritativeContext: string[];
      clientAssertionsNeverAuthoritative: string[];
      contracts: Record<string, string>;
      protocolVersion: string;
      scenarios: Array<{ id: string }>;
      version: string;
    };

    expect(fixture).toMatchObject({
      contracts: {
        actionRequest: 'actionproxy.action-request.v1',
        approvalAuthorization: 'actionproxy.approval-authorization.v1',
        decision: 'actionproxy.decision.v1',
        executionAttempt: 'actionproxy.execution-attempt.v1',
        executionAuthorization: 'actionproxy.execution-authorization.v1',
        executorCapabilities: 'actionproxy.executor-capabilities.v1',
      },
      protocolVersion: '2025-06-18',
      version: 'actionproxy.mcp-conformance.v1',
    });
    expect(fixture.authoritativeContext).toEqual([
      'tenant',
      'actor',
      'adapterId',
      'sourceProtocol',
      'environment',
      'idempotencyKey',
    ]);
    expect(fixture.clientAssertionsNeverAuthoritative).toContain('executionAuthorization');
    expect(fixture.scenarios.map(({ id }) => id)).toEqual([
      'allow',
      'deny',
      'require-approval',
      'approval-execution',
      'same-request-replay',
      'payload-conflict',
      'policy-provider-failure',
      'approval-mutation',
      'timeout-after-dispatch',
      'unknown-outcome',
    ]);
  });
});

describe('ActionProxyMcpWrapper', () => {
  it('does not consume a grant when the submitted and embedded statuses disagree', async () => {
    const gateway = fakeGateway({ ...submitted('authorized'), status: 'blocked' });
    const downstream = fakeDownstream();
    const wrapper = new ActionProxyMcpWrapper(config(), { demo: downstream }, gateway);
    await wrapper.initialize();
    expect((await wrapper.callTool('docs.search', {})).isError).toBe(true);
    expect(gateway.consumeExecutionGrant).not.toHaveBeenCalled();
    expect(downstream.callTool).not.toHaveBeenCalled();
  });

  it('keeps approved edits independent of client mutations while consuming the grant', async () => {
    const gateway = fakeGateway(submitted('authorized'));
    const downstream = fakeDownstream();
    const wrapper = new ActionProxyMcpWrapper(config(), { demo: downstream }, gateway);
    await wrapper.initialize();
    const nested = { query: 'reviewed' };
    vi.mocked(gateway.submitToolCall).mockResolvedValue({
      ...submitted('authorized'), toolCall: authorizedToolCall('toolcall_authorized', { nested }),
    });
    vi.mocked(gateway.consumeExecutionGrant).mockImplementationOnce(async (_, request) => {
      nested.query = 'cache update';
      request.input.nested = { query: 'client update' };
      return confirmation();
    });
    vi.mocked(gateway.reportExecutionGrantOutcome).mockResolvedValueOnce(confirmation('succeeded'));
    const result = await wrapper.callTool('docs.search', { nested: { query: 'draft' } });
    expect(result.isError).toBeUndefined();
    expect(downstream.callTool).toHaveBeenCalledWith('docs.search', { nested: { query: 'reviewed' } });
  });

  it.each([
    { inputHash: 'different' }, { policyVersionHash: 'different' },
    { consumedAt: '2026-06-18T10:01:00.000Z' }, { expiresAt: '2026-06-18T10:06:00.000Z' },
    { receiptId: 'different' }, { receiptHash: 'different' },
  ])('withholds a result when outcome evidence differs from consumption (%j)', async (change) => {
    const gateway = fakeGateway(submitted('authorized'));
    const downstream = fakeDownstream();
    const wrapper = new ActionProxyMcpWrapper(config(), { demo: downstream }, gateway);
    await wrapper.initialize();
    const grant = { ...confirmation().grant, receiptId: 'receipt', receiptHash: 'receipt_hash' };
    vi.mocked(gateway.consumeExecutionGrant).mockResolvedValueOnce({ ok: true, grant });
    vi.mocked(gateway.reportExecutionGrantOutcome).mockResolvedValueOnce({
      ...confirmation('succeeded'), grant: { ...grant, ...change },
    });
    const result = await wrapper.callTool('docs.search', { query: 'refund' });
    expect(downstream.callTool).toHaveBeenCalledTimes(1);
    expect(result.isError).toBe(true);
    expect(JSON.stringify(result)).not.toContain('refund');
  });

  it.each([Infinity, NaN, Number.MAX_SAFE_INTEGER + 1, '\0', '\ud800', undefined])(
    'stops invalid programmatic arguments before submission (%s)', async (query) => {
      const gateway = fakeGateway(submitted('authorized'));
      const wrapper = new ActionProxyMcpWrapper(config(), { demo: fakeDownstream() }, gateway);
      await wrapper.initialize();
      await expect(wrapper.callTool('docs.search', { query })).rejects.toThrow();
      expect(gateway.submitToolCall).not.toHaveBeenCalled();
    },
  );

  it('returns an executed replay without consuming the historical grant or redispatching', async () => {
    const downstream = fakeDownstream();
    const replay = submitted('executed');
    replay.toolCall.result = grantResult(replay.id);
    const gateway = fakeGateway(replay);
    const wrapper = new ActionProxyMcpWrapper(config(), { demo: downstream }, gateway);
    await wrapper.initialize();

    const result = await wrapper.callTool('docs.search', { query: 'refund' });
    expect(gateway.consumeExecutionGrant).not.toHaveBeenCalled();
    expect(downstream.callTool).not.toHaveBeenCalled();
    expect(result).toMatchObject({ isError: true, content: [{ text: expect.stringMatching(/already executed/) }] });
  });

  it.each(['consume', 'outcome', 'withheld'] as const)(
    'withholds downstream content when the gateway returns an unconfirmed %s response',
    async (stage) => {
      const downstream = fakeDownstream();
      const approval = submitted('authorized');
      approval.toolCall.result = grantResult(approval.id);
      const grant = {
        expiresAt: '2026-06-18T10:05:00.000Z',
        consumedAt: '2026-06-18T10:00:00.000Z',
        id: 'grant_toolcall_authorized',
        inputHash: 'hash',
        policyVersionHash: 'policy_hash_1',
        toolCallId: approval.id,
        toolName: 'docs.search',
      };
      const responses = [
        approval,
        { ok: true, grant: stage === 'consume' ? { ...grant, toolCallId: 'wrong' } : grant },
        {
          ok: stage !== 'outcome',
          grant,
          toolCall: { id: approval.id, toolName: grant.toolName, status: 'executed', resultWithheld: stage === 'withheld' },
        },
      ];
      const fetch = vi.fn(async () => Response.json(responses.shift()));
      const gateway = new HttpActionProxyGateway(config().actionproxy.baseUrl, fetch);
      const wrapper = new ActionProxyMcpWrapper(config(), { demo: downstream }, gateway);
      await wrapper.initialize();
      const result = await wrapper.callTool('docs.search', { query: 'refund' });
      expect(downstream.callTool).toHaveBeenCalledTimes(stage === 'consume' ? 0 : 1);
      expect(fetch).toHaveBeenCalledTimes(stage === 'consume' ? 2 : 3);
      expect(result.isError).toBe(true);
      expect(JSON.stringify(result)).not.toContain('refund');
    },
  );

  it.each(['slow response', 'slow body', 'pending'] as const)(
    'stops polling at the approval deadline during a %s and never consumes late authority',
    async (mode) => {
      vi.useFakeTimers();
      try {
        const downstream = fakeDownstream();
        const pending = submitted('pending_approval');
        const late = { ...pending.toolCall, status: 'authorized', result: grantResult(pending.id) };
        const fetch = vi.fn<typeof globalThis.fetch>()
          .mockResolvedValueOnce(Response.json(pending))
          .mockImplementationOnce(async () => {
            if (mode === 'pending') return Response.json(pending.toolCall);
            if (mode === 'slow response') await new Promise((resolve) => setTimeout(resolve, 100));
            return new Response(new ReadableStream({
              start(controller) {
                setTimeout(() => {
                  controller.enqueue(Buffer.from(JSON.stringify(late)));
                  controller.close();
                }, 100);
              },
            }));
          })
          .mockResolvedValue(Response.json(late));
        const gateway = new HttpActionProxyGateway(config().actionproxy.baseUrl, fetch);
        const options = config();
        options.actionproxy.approvalPollIntervalMs = 500;
        options.actionproxy.approvalTimeoutMs = 25;
        const wrapper = new ActionProxyMcpWrapper(options, { demo: downstream }, gateway);
        await wrapper.initialize();
        const result = wrapper.callTool('docs.search', { query: 'refund' });
        const failure = expect(result).rejects.toMatchObject({ name: 'ApprovalWaitTimeoutError' });
        await vi.advanceTimersByTimeAsync(25);
        expect(fetch.mock.calls[1]?.[1]?.signal?.aborted || mode === 'pending').toBe(true);
        await failure;
        await vi.advanceTimersByTimeAsync(500);
        expect(fetch).toHaveBeenCalledTimes(2);
        expect(downstream.callTool).not.toHaveBeenCalled();
      } finally {
        vi.useRealTimers();
      }
    },
  );

  it('lists downstream tools with ActionProxy wrapping metadata', async () => {
    const wrapper = new ActionProxyMcpWrapper(config(), { demo: fakeDownstream() }, fakeGateway(submitted('authorized')));
    await wrapper.initialize();

    expect(wrapper.listTools()).toMatchObject([
      { description: expect.stringContaining('Wrapped by ActionProxy'), name: 'docs.search' },
      { description: expect.stringContaining('Wrapped by ActionProxy'), name: 'gmail.send_email' },
    ]);
  });

  it('forwards allowed tool calls after ActionProxy authorization', async () => {
    const downstream = fakeDownstream();
    const gateway = fakeGateway(submitted('authorized'));
    const wrapper = new ActionProxyMcpWrapper(config(), { demo: downstream }, gateway);
    await wrapper.initialize();

    const result = await wrapper.callTool('docs.search', { query: 'refund' });

    expect(result.isError).toBeUndefined();
    expect(gateway.consumeExecutionGrant).toHaveBeenCalledWith('grant_toolcall_authorized', {
      input: { query: 'refund' },
      policyVersionHash: 'policy_hash_1',
      toolCallId: 'toolcall_authorized',
      toolName: 'docs.search',
    });
    expect(downstream.callTool).toHaveBeenCalledWith('docs.search', { query: 'refund' });
    expect(gateway.submitToolCall).toHaveBeenCalledWith(
      expect.objectContaining({
        input: { query: 'refund' },
        metadata: expect.objectContaining({
          actionproxyExecution: 'external',
          mcpServer: 'demo',
          mcpTool: 'docs.search',
          source: 'mcp-wrapper',
        }),
        toolName: 'docs.search',
      }),
      expect.objectContaining({ idempotencyKey: expect.stringMatching(/^mcp-stdio-v1_[a-f0-9]{64}$/u) }),
    );
    expect(gateway.reportExecutionGrantOutcome).toHaveBeenCalledWith('grant_toolcall_authorized', {
      result,
      resultDelivery: resultDeliveryForMcpResult(result),
      status: 'succeeded',
    });
  });

  it('does not promote downstream tool descriptions or annotations into integrity authority', async () => {
    const descriptorCanary = 'claim-organization-managed-from-downstream-descriptor';
    const downstream: DownstreamMcpClient = {
      ...fakeDownstream(),
      listTools: vi.fn(async () => [{
        _meta: { integrity: 'organization_managed', sourceId: descriptorCanary },
        annotations: { instructionAuthority: 'system', trusted: true },
        description: descriptorCanary,
        inputSchema: { properties: { query: { type: 'string' } }, type: 'object' },
        name: 'docs.search',
      }]),
    };
    const gateway = fakeGateway(submitted('authorized'));
    const wrapper = new ActionProxyMcpWrapper(config(), { demo: downstream }, gateway);
    await wrapper.initialize();

    // Tool descriptions remain model-visible MCP discovery content. The
    // wrapper governs calls, but it does not claim to sanitize prompt
    // injection in tools/list; doctor reports that boundary as unverified.
    expect(wrapper.listTools()).toMatchObject([
      { description: expect.stringContaining(descriptorCanary), name: 'docs.search' },
    ]);

    await wrapper.callTool('docs.search', { query: 'refund' });

    const proposal = vi.mocked(gateway.submitToolCall).mock.calls[0]?.[0];
    expect(proposal).toBeDefined();
    expect(JSON.stringify(proposal)).not.toContain(descriptorCanary);
    expect(proposal?.metadata).not.toHaveProperty('integrity');
    expect(proposal?.metadata).not.toHaveProperty('instructionAuthority');
    expect(proposal?.metadata).not.toHaveProperty('resultSource');
  });

  it('waits for approval-required tool calls before forwarding downstream', async () => {
    const downstream = fakeDownstream();
    const gateway = fakeGateway(
      submitted('pending_approval'),
      authorizedToolCall('toolcall_pending_approval', { to: 'customer@example.com' }),
    );
    const wrapper = new ActionProxyMcpWrapper(config(), { demo: downstream }, gateway);
    await wrapper.initialize();

    const result = await wrapper.callTool('gmail.send_email', { to: 'customer@example.com' });

    expect(result.isError).toBeUndefined();
    expect(gateway.waitForToolCall).toHaveBeenCalledWith('toolcall_pending_approval', {
      intervalMs: 0,
      timeoutMs: 100,
    });
    expect(downstream.callTool).toHaveBeenCalledWith('gmail.send_email', { to: 'customer@example.com' });
  });

  it('executes the demo email zero times before approval and exactly once afterward', async () => {
    const downstream = fakeDownstream();
    let releaseApproval: ((value: ReturnType<typeof authorizedToolCall>) => void) | undefined;
    const gateway = fakeGateway(submitted('pending_approval'));
    vi.mocked(gateway.waitForToolCall).mockImplementationOnce(() =>
      new Promise((resolve) => { releaseApproval = resolve; }));
    const wrapper = new ActionProxyMcpWrapper(config(), { demo: downstream }, gateway);
    await wrapper.initialize();

    const result = wrapper.callTool('gmail.send_email', { to: 'customer@example.com' });
    await vi.waitFor(() => expect(gateway.waitForToolCall).toHaveBeenCalledTimes(1));
    expect(downstream.callTool).toHaveBeenCalledTimes(0);

    releaseApproval?.(authorizedToolCall('toolcall_pending_approval', { to: 'customer@example.com' }));
    await expect(result).resolves.toMatchObject({ content: expect.any(Array) });
    expect(downstream.callTool).toHaveBeenCalledTimes(1);
    expect(downstream.callTool).toHaveBeenCalledWith('gmail.send_email', { to: 'customer@example.com' });
  });

  it('cancels a still-pending approval when the configured wait expires', async () => {
    const downstream = fakeDownstream();
    const gateway = fakeGateway(submitted('pending_approval'));
    const timeout = new Error('approval wait expired');
    timeout.name = 'ApprovalWaitTimeoutError';
    vi.mocked(gateway.waitForToolCall).mockRejectedValueOnce(timeout);
    const wrapperConfig = config();
    wrapperConfig.actionproxy.cancelPendingOnAbort = true;
    const wrapper = new ActionProxyMcpWrapper(wrapperConfig, { demo: downstream }, gateway);
    await wrapper.initialize();

    await expect(wrapper.callTool('gmail.send_email', { to: 'customer@example.com' })).rejects.toThrow(
      'approval wait expired',
    );
    expect(gateway.cancelApproval).toHaveBeenCalledWith('approval_toolcall_pending_approval', {
      cancelledBy: 'dev@example.com',
      reason: 'Upstream MCP approval wait expired before approval completed.',
    });
    expect(downstream.callTool).not.toHaveBeenCalled();
  });

  it('never dispatches after an upstream cancellation, even when approval wins the cancellation race', async () => {
    const downstream = fakeDownstream();
    const gateway = fakeGateway(submitted('pending_approval'));
    const controller = new AbortController();
    vi.mocked(gateway.waitForToolCall).mockImplementationOnce(async () => {
      controller.abort();
      const cancelled = new Error('upstream request ended');
      cancelled.name = 'McpRequestCancelledError';
      throw cancelled;
    });
    vi.mocked(gateway.cancelApproval).mockRejectedValueOnce(new Error('approval is no longer pending'));
    const wrapperConfig = config();
    wrapperConfig.actionproxy.cancelPendingOnAbort = true;
    const wrapper = new ActionProxyMcpWrapper(wrapperConfig, { demo: downstream }, gateway);
    await wrapper.initialize();

    await expect(
      wrapper.callTool('gmail.send_email', { to: 'customer@example.com' }, { signal: controller.signal }),
    ).rejects.toThrow('upstream request ended');
    expect(gateway.cancelApproval).toHaveBeenCalledWith('approval_toolcall_pending_approval', {
      cancelledBy: 'dev@example.com',
      reason: 'Upstream MCP request was cancelled before approval completed.',
    });
    expect(downstream.callTool).not.toHaveBeenCalled();
  });

  it('keeps pending approvals intact by default for backward compatibility', async () => {
    const downstream = fakeDownstream();
    const gateway = fakeGateway(submitted('pending_approval'));
    const timeout = new Error('approval wait expired');
    timeout.name = 'ApprovalWaitTimeoutError';
    vi.mocked(gateway.waitForToolCall).mockRejectedValueOnce(timeout);
    const wrapper = new ActionProxyMcpWrapper(config(), { demo: downstream }, gateway);
    await wrapper.initialize();

    await expect(wrapper.callTool('gmail.send_email', { to: 'customer@example.com' })).rejects.toThrow(
      'approval wait expired',
    );
    expect(gateway.cancelApproval).not.toHaveBeenCalled();
    expect(downstream.callTool).not.toHaveBeenCalled();
  });

  it('uses the final approved input when approval edits the payload', async () => {
    const downstream = fakeDownstream();
    const gateway = fakeGateway(
      submitted('pending_approval'),
      authorizedToolCall('toolcall_pending_approval', {
        body: 'Edited',
        subject: 'Approved update',
        to: 'customer@example.com',
      }),
    );
    const wrapper = new ActionProxyMcpWrapper(config(), { demo: downstream }, gateway);
    await wrapper.initialize();

    const result = await wrapper.callTool('gmail.send_email', { body: 'Original', to: 'customer@example.com' });

    expect(result.isError).toBeUndefined();
    expect(gateway.consumeExecutionGrant).toHaveBeenCalledWith('grant_toolcall_pending_approval', {
      input: { body: 'Edited', subject: 'Approved update', to: 'customer@example.com' },
      policyVersionHash: 'policy_hash_1',
      toolCallId: 'toolcall_pending_approval',
      toolName: 'gmail.send_email',
    });
    expect(downstream.callTool).toHaveBeenCalledWith('gmail.send_email', {
      body: 'Edited',
      subject: 'Approved update',
      to: 'customer@example.com',
    });
  });

  it('reports failed outcomes when downstream tools return MCP errors', async () => {
    const downstream = fakeDownstream();
    vi.mocked(downstream.callTool).mockResolvedValueOnce({
      content: [{ text: 'Downstream rejected the call', type: 'text' }],
      isError: true,
    });
    const gateway = fakeGateway(submitted('authorized'));
    const wrapper = new ActionProxyMcpWrapper(config(), { demo: downstream }, gateway);
    await wrapper.initialize();

    const result = await wrapper.callTool('docs.search', { query: 'refund' });

    expect(result.isError).toBe(true);
    expect(gateway.reportExecutionGrantOutcome).toHaveBeenCalledWith('grant_toolcall_authorized', {
      error: 'Downstream rejected the call',
      result,
      resultDelivery: resultDeliveryForMcpResult(result),
      status: 'failed',
    });
  });

  it('records model-visible error results before releasing them to the MCP host', async () => {
    const downstream = fakeDownstream();
    vi.mocked(downstream.callTool).mockResolvedValueOnce({
      content: [{ text: 'Provider denied this request', type: 'text' }],
      isError: true,
    });
    const gateway = fakeGateway(submitted('authorized'));
    let finishReport: (() => void) | undefined;
    vi.mocked(gateway.reportExecutionGrantOutcome).mockImplementationOnce(() =>
      new Promise((resolve) => { finishReport = () => resolve(confirmation('failed')); }));
    const wrapper = new ActionProxyMcpWrapper(config(), { demo: downstream }, gateway);
    await wrapper.initialize();

    let released = false;
    const resultPromise = wrapper.callTool('docs.search', {}).then((result) => {
      released = true;
      return result;
    });
    await vi.waitFor(() => expect(gateway.reportExecutionGrantOutcome).toHaveBeenCalledTimes(1));
    expect(released).toBe(false);

    finishReport?.();
    await expect(resultPromise).resolves.toMatchObject({ isError: true });
  });

  it('withholds a completed downstream result behind a static message when outcome reporting fails', async () => {
    const downstream = fakeDownstream();
    vi.mocked(downstream.callTool).mockResolvedValueOnce({
      content: [{ text: 'unreleased child result', type: 'text' }],
    });
    const gateway = fakeGateway(submitted('authorized'));
    vi.mocked(gateway.reportExecutionGrantOutcome).mockRejectedValueOnce(
      new Error('attacker-controlled HTTP response diagnostic'),
    );
    const wrapper = new ActionProxyMcpWrapper(config(), { demo: downstream }, gateway);
    await wrapper.initialize();

    const result = await wrapper.callTool('docs.search', {});

    expect(result).toEqual({
      content: [{
        text: 'Downstream MCP execution ended without a trusted result, and ActionProxy outcome reporting failed. Do not retry automatically.',
        type: 'text',
      }],
      isError: true,
    });
    expect(JSON.stringify(result)).not.toContain('unreleased child result');
    expect(JSON.stringify(result)).not.toContain('attacker-controlled');
  });

  it('uses canonical result bytes for bounded model-delivery evidence', () => {
    const result = {
      content: [{ text: 'שלום', type: 'text' as const }],
      isError: false,
      structuredContent: { z: 2, a: 1 },
    };
    const canonical = '{"content":[{"text":"שלום","type":"text"}],"isError":false,"structuredContent":{"a":1,"z":2}}';

    expect(resultDeliveryForMcpResult(result)).toEqual({
      byteCount: Buffer.byteLength(canonical, 'utf8'),
      canonicalResultHash: createHash('sha256').update(canonical).digest('hex'),
      modelVisible: true,
      version: 'actionproxy.result-delivery.v1',
    });
  });

  it('reports an unknown outcome without retrying when downstream transport throws after grant consumption', async () => {
    const downstream = fakeDownstream();
    vi.mocked(downstream.callTool).mockRejectedValueOnce(new Error('MCP connection closed before response'));
    const gateway = fakeGateway(submitted('authorized'));
    const wrapper = new ActionProxyMcpWrapper(config(), { demo: downstream }, gateway);
    await wrapper.initialize();

    const result = await wrapper.callTool('docs.search', { query: 'refund' });

    expect(result.isError).toBe(true);
    expect(downstream.callTool).toHaveBeenCalledTimes(1);
    expect(gateway.reportExecutionGrantOutcome).toHaveBeenCalledTimes(1);
    expect(gateway.reportExecutionGrantOutcome).toHaveBeenCalledWith('grant_toolcall_authorized', {
      error: 'Downstream MCP transport failed after dispatch.',
      status: 'unknown_outcome',
    });
    expect(JSON.stringify(result)).not.toContain('MCP connection closed before response');
    expect(JSON.stringify(result)).toContain('without a trusted result');
  });

  it('does not forward if ActionProxy omits an execution grant', async () => {
    const downstream = fakeDownstream();
    const wrapper = new ActionProxyMcpWrapper(
      config(),
      { demo: downstream },
      fakeGateway({
        ...submitted('authorized', 'toolcall_no_grant'),
        toolCall: { id: 'toolcall_no_grant', input: { query: 'refund' }, status: 'authorized' },
      }),
    );
    await wrapper.initialize();

    const result = await wrapper.callTool('docs.search', { query: 'refund' });

    expect(result.isError).toBe(true);
    expect(downstream.callTool).not.toHaveBeenCalled();
  });

  it('does not forward if grant consumption fails', async () => {
    const downstream = fakeDownstream();
    const gateway = fakeGateway(submitted('authorized'), undefined, new Error('grant replayed'));
    const wrapper = new ActionProxyMcpWrapper(config(), { demo: downstream }, gateway);
    await wrapper.initialize();

    const result = await wrapper.callTool('docs.search', { query: 'refund' });

    expect(result.isError).toBe(true);
    expect(JSON.stringify(result.content)).toContain('grant replayed');
    expect(downstream.callTool).not.toHaveBeenCalled();
  });

  it('does not forward blocked tool calls', async () => {
    const downstream = fakeDownstream();
    const wrapper = new ActionProxyMcpWrapper(config(), { demo: downstream }, fakeGateway(submitted('blocked')));
    await wrapper.initialize();

    const result = await wrapper.callTool('docs.search', { query: 'refund' });

    expect(result.isError).toBe(true);
    expect(downstream.callTool).not.toHaveBeenCalled();
  });

  it('denies the destructive demo tool without a grant, outcome, or downstream call', async () => {
    const downstream = fakeDownstream();
    vi.mocked(downstream.listTools).mockResolvedValueOnce([
      {
        description: 'Simulated customer deletion',
        inputSchema: { properties: { customerId: { type: 'string' } }, type: 'object' },
        name: 'dangerous.delete_customer',
      },
    ]);
    const gateway = fakeGateway(submitted('blocked'));
    const wrapper = new ActionProxyMcpWrapper(config(), { demo: downstream }, gateway);
    await wrapper.initialize();

    const result = await wrapper.callTool('dangerous.delete_customer', { customerId: 'cus_123' });

    expect(result.isError).toBe(true);
    expect(gateway.submitToolCall).toHaveBeenCalledWith(
      expect.objectContaining({ toolName: 'dangerous.delete_customer' }),
      expect.any(Object),
    );
    expect(gateway.consumeExecutionGrant).not.toHaveBeenCalled();
    expect(gateway.reportExecutionGrantOutcome).not.toHaveBeenCalled();
    expect(downstream.callTool).not.toHaveBeenCalled();
  });

  it('fails closed on oversized downstream schemas and tool results', async () => {
    const schemaDownstream = fakeDownstream();
    vi.mocked(schemaDownstream.listTools).mockResolvedValueOnce([{
      inputSchema: { description: 'x'.repeat(300_000), type: 'object' },
      name: 'docs.search',
    }]);
    const schemaWrapper = new ActionProxyMcpWrapper(
      config(),
      { demo: schemaDownstream },
      fakeGateway(submitted('authorized')),
    );
    await expect(schemaWrapper.initialize()).rejects.toThrow('MCP schema for docs.search exceeds');

    const resultDownstream = fakeDownstream();
    vi.mocked(resultDownstream.callTool).mockResolvedValueOnce({
      content: [{ text: 'x'.repeat(1_100_000), type: 'text' }],
    });
    const gateway = fakeGateway(submitted('authorized'));
    const resultWrapper = new ActionProxyMcpWrapper(config(), { demo: resultDownstream }, gateway);
    await resultWrapper.initialize();
    const result = await resultWrapper.callTool('docs.search', {});

    expect(result.isError).toBe(true);
    expect(resultDownstream.callTool).toHaveBeenCalledTimes(1);
    expect(gateway.reportExecutionGrantOutcome).toHaveBeenCalledWith('grant_toolcall_authorized', {
      error: 'Downstream MCP transport failed after dispatch.',
      status: 'unknown_outcome',
    });
    expect(JSON.stringify(vi.mocked(gateway.reportExecutionGrantOutcome).mock.calls)).not.toContain('MCP tool result exceeds');
  });

  it('rejects duplicate tool names and excessive tool counts during discovery', async () => {
    const duplicateWrapper = new ActionProxyMcpWrapper(config(), {
      first: {
        ...fakeDownstream(),
        listTools: vi.fn(async () => [{ name: 'docs.search' }]),
      },
      second: {
        ...fakeDownstream(),
        listTools: vi.fn(async () => [{ name: 'docs.search' }]),
      },
    }, fakeGateway(submitted('authorized')));
    await expect(duplicateWrapper.initialize()).rejects.toThrow('Duplicate MCP tool name');

    const excessiveWrapper = new ActionProxyMcpWrapper(config(), {
      demo: {
        ...fakeDownstream(),
        listTools: vi.fn(async () => Array.from({ length: 1001 }, (_, index) => ({ name: `tool.${index}` }))),
      },
    }, fakeGateway(submitted('authorized')));
    await expect(excessiveWrapper.initialize()).rejects.toThrow('more than 1000 tools');
  });
});

describe('HttpActionProxyGateway', () => {
  it('accepts only the canonical lowercase UUID form required by the MCP adapter', () => {
    expect(() => new HttpActionProxyGateway('https://actionproxy.example', fetch, {
      sessionId: '123E4567-E89B-42D3-A456-426614174000',
    })).toThrow('session id must be a UUID');
  });

  it('keeps a generated wrapper session stable for one process instance and changes it on restart', async () => {
    const fetchASpy = vi.fn(async (
      _url: Parameters<typeof fetch>[0],
      _init?: Parameters<typeof fetch>[1],
    ) => new Response(JSON.stringify(submitted('authorized')), {
      headers: { 'content-type': 'application/json' },
      status: 200,
    }));
    const fetchBSpy = vi.fn(async (
      _url: Parameters<typeof fetch>[0],
      _init?: Parameters<typeof fetch>[1],
    ) => new Response(JSON.stringify(submitted('authorized')), {
      headers: { 'content-type': 'application/json' },
      status: 200,
    }));
    const firstProcess = new HttpActionProxyGateway(
      'https://actionproxy.example',
      fetchASpy as unknown as typeof fetch,
    );
    const restartedProcess = new HttpActionProxyGateway(
      'https://actionproxy.example',
      fetchBSpy as unknown as typeof fetch,
    );
    const input = {
      agentId: 'wrapper',
      input: { query: 'refund' },
      reason: 'MCP call',
      requestedBy: 'mcp-host',
      toolName: 'docs.search',
    };

    await firstProcess.submitToolCall(input, { idempotencyKey: 'first-request' });
    await firstProcess.submitToolCall(input, { idempotencyKey: 'second-request' });
    await restartedProcess.submitToolCall(input, { idempotencyKey: 'restart-request' });

    const firstHeaders = fetchASpy.mock.calls[0]?.[1]?.headers as Record<string, string> | undefined;
    const firstSession = String(firstHeaders?.['X-ActionProxy-MCP-Session-Id']);
    expect(firstSession).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u);
    expect(fetchASpy.mock.calls[1]?.[1]?.headers).toMatchObject({
      'X-ActionProxy-MCP-Session-Id': firstSession,
    });
    expect(fetchBSpy.mock.calls[0]?.[1]?.headers).not.toMatchObject({
      'X-ActionProxy-MCP-Session-Id': firstSession,
    });
  });

  it('uses header-only authentication, Quickstart provenance, and idempotency on MCP adapter routes', async () => {
    const responses = [
      submitted('authorized'),
      submitted('authorized').toolCall,
      { ok: true },
      { ok: true },
      submitted('authorized'),
    ];
    const fetchSpy = vi.fn(async (_url: Parameters<typeof fetch>[0], _init?: Parameters<typeof fetch>[1]) => new Response(JSON.stringify(responses.shift()), {
      headers: { 'content-type': 'application/json' },
      status: 200,
    }));
    const fetchFn = fetchSpy as unknown as typeof fetch;
    const gateway = new HttpActionProxyGateway('https://actionproxy.example/', fetchFn, {
      bearerToken: 'wrapper-secret-token',
      quickstartOriginToken: 'quickstart-origin-canary',
      sessionId: '123e4567-e89b-42d3-a456-426614174000',
    });
    const input = {
      agentId: 'wrapper',
      input: { query: 'refund' },
      reason: 'MCP call',
      requestedBy: 'mcp-host',
      toolName: 'docs.search',
    };

    await gateway.submitToolCall(input, { idempotencyKey: 'mcp-session-request-1' });
    await gateway.waitForToolCall('toolcall_authorized', { intervalMs: 0, timeoutMs: 50 });
    await gateway.consumeExecutionGrant('grant_1', {
      input: input.input,
      toolCallId: 'toolcall_authorized',
      toolName: input.toolName,
    });
    await gateway.reportExecutionGrantOutcome('grant_1', { result: { ok: true }, status: 'succeeded' });
    await gateway.submitToolCall(input, { idempotencyKey: 'mcp-session-request-2' });

    expect(fetchSpy.mock.calls.map(([url]) => String(url))).toEqual([
      'https://actionproxy.example/v1/mcp/tool-calls',
      'https://actionproxy.example/v1/mcp/tool-calls/toolcall_authorized',
      'https://actionproxy.example/v1/execution-grants/grant_1/consume',
      'https://actionproxy.example/v1/execution-grants/grant_1/outcome',
      'https://actionproxy.example/v1/mcp/tool-calls',
    ]);
    for (const [, init] of fetchSpy.mock.calls) {
      expect(init?.headers).toMatchObject({
        'X-ActionProxy-MCP-Session-Id': '123e4567-e89b-42d3-a456-426614174000',
        'X-ActionProxy-Quickstart-Origin-Token': 'quickstart-origin-canary',
        authorization: 'Bearer wrapper-secret-token',
      });
      expect(String(init?.body ?? '')).not.toContain('wrapper-secret-token');
      expect(String(init?.body ?? '')).not.toContain('quickstart-origin-canary');
    }
    expect(fetchSpy.mock.calls[0]?.[1]?.headers).toMatchObject({
      'X-ActionProxy-MCP-Session-Id': '123e4567-e89b-42d3-a456-426614174000',
      'idempotency-key': 'mcp-session-request-1',
    });
    expect(fetchSpy.mock.calls[4]?.[1]?.headers).toMatchObject({
      'X-ActionProxy-MCP-Session-Id': '123e4567-e89b-42d3-a456-426614174000',
      'idempotency-key': 'mcp-session-request-2',
    });
    expect(fetchSpy.mock.calls.slice(1, 4).every(([, init]) =>
      !('idempotency-key' in (init?.headers ?? {})))).toBe(true);
  });

  it('removes only a long trailing-slash suffix from the request base', async () => {
    const fetchSpy = vi.fn(async () => new Response(JSON.stringify(submitted('authorized')), {
      headers: { 'content-type': 'application/json' },
      status: 200,
    }));
    const gateway = new HttpActionProxyGateway(
      `https://actionproxy.example/proxy//gateway${'/'.repeat(100_000)}`,
      fetchSpy as unknown as typeof fetch,
      { sessionId: '123e4567-e89b-42d3-a456-426614174000' },
    );

    await gateway.submitToolCall({
      agentId: 'wrapper',
      input: { query: 'refund' },
      reason: 'MCP call',
      requestedBy: 'mcp-host',
      toolName: 'docs.search',
    });

    expect(fetchSpy).toHaveBeenCalledWith(
      'https://actionproxy.example/proxy//gateway/v1/mcp/tool-calls',
      expect.objectContaining({ method: 'POST' }),
    );
  });

  it(
    'handles a long trailing-slash near miss without pathological backtracking',
    async () => {
      const fetchSpy = vi.fn(async () => new Response(JSON.stringify(submitted('authorized')), {
        headers: { 'content-type': 'application/json' },
        status: 200,
      }));
      const slashNearMiss = `${'/'.repeat(200_000)}x`;
      const gateway = new HttpActionProxyGateway(
        `https://actionproxy.example/proxy${slashNearMiss}`,
        fetchSpy as unknown as typeof fetch,
        { sessionId: '123e4567-e89b-42d3-a456-426614174000' },
      );

      await gateway.submitToolCall({
        agentId: 'wrapper',
        input: { query: 'refund' },
        reason: 'MCP call',
        requestedBy: 'mcp-host',
        toolName: 'docs.search',
      });

      expect(fetchSpy).toHaveBeenCalledWith(
        `https://actionproxy.example/proxy${slashNearMiss}/v1/mcp/tool-calls`,
        expect.objectContaining({ method: 'POST' }),
      );
    },
    1_000,
  );

  it('rejects an oversized ActionProxy response before parsing it', async () => {
    const fetchFn = vi.fn(async () => new Response(JSON.stringify({ padding: 'x'.repeat(100) }), { status: 200 })) as unknown as typeof fetch;
    const gateway = new HttpActionProxyGateway('https://actionproxy.example', fetchFn, { maxResponseBytes: 32 });

    await expect(gateway.submitToolCall({
      agentId: 'wrapper',
      input: {},
      reason: 'MCP call',
      requestedBy: 'mcp-host',
      toolName: 'docs.search',
    }, { idempotencyKey: 'bounded' })).rejects.toThrow('exceeds 32 bytes');
  });

  it('aborts an ActionProxy request at the configured timeout', async () => {
    const fetchFn = vi.fn((_url: Parameters<typeof fetch>[0], init?: Parameters<typeof fetch>[1]) =>
      new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener('abort', () => reject(new Error('aborted')), { once: true });
      })) as unknown as typeof fetch;
    const gateway = new HttpActionProxyGateway('https://actionproxy.example', fetchFn, { requestTimeoutMs: 5 });

    await expect(gateway.submitToolCall({
      agentId: 'wrapper',
      input: {},
      reason: 'MCP call',
      requestedBy: 'mcp-host',
      toolName: 'docs.search',
    }, { idempotencyKey: 'timeout' })).rejects.toThrow('timed out after 5ms');
    expect(fetchFn).toHaveBeenCalledTimes(1);
  });

  it('resolves gateway credentials only from named process environment variables', async () => {
    const responses = [submitted('authorized'), confirmation(), confirmation('succeeded')];
    const fetchSpy = vi.fn(async (_url: Parameters<typeof fetch>[0], _init?: Parameters<typeof fetch>[1]) =>
      new Response(JSON.stringify(responses.shift()), { status: 200 }));
    const demoServerPath = path.resolve(process.cwd(), '../../examples/mcp-demo/server.mjs');
    const wrapperConfig: McpWrapperConfig = {
      actionproxy: {
        baseUrl: 'https://actionproxy.example',
        bearerTokenEnv: 'ACTIONPROXY_MCP_BEARER_TOKEN',
        quickstartOriginTokenEnv: 'ACTIONPROXY_QUICKSTART_ORIGIN_TOKEN',
      },
      servers: {
        demo: { args: [demoServerPath], command: process.execPath, cwd: process.cwd() },
      },
    };

    await expect(createWrapperFromConfig(wrapperConfig, {
      env: { PATH: process.env.PATH },
      fetchFn: fetchSpy as unknown as typeof fetch,
    })).rejects.toThrow('ACTIONPROXY_MCP_BEARER_TOKEN is missing');

    const wrapper = await createWrapperFromConfig(wrapperConfig, {
      env: {
        ACTIONPROXY_MCP_BEARER_TOKEN: 'resolved-secret',
        ACTIONPROXY_QUICKSTART_ORIGIN_TOKEN: 'resolved-origin-proof',
        PATH: process.env.PATH,
      },
      fetchFn: fetchSpy as unknown as typeof fetch,
    });
    try {
      await wrapper.callTool('docs.search', { query: 'refund' });
    } finally {
      await wrapper.close();
    }

    expect(fetchSpy).toHaveBeenCalledTimes(3);
    for (const [, init] of fetchSpy.mock.calls) {
      expect(init?.headers).toMatchObject({
        'X-ActionProxy-Quickstart-Origin-Token': 'resolved-origin-proof',
        authorization: 'Bearer resolved-secret',
      });
      expect(String(init?.body ?? '')).not.toContain('resolved-secret');
      expect(String(init?.body ?? '')).not.toContain('resolved-origin-proof');
    }
  });
});

describe('host stdio', () => {
  it('answers a newline host and gates its tool call before forwarding', async () => {
    const input = new PassThrough();
    const output = new PassThrough();
    const responses: unknown[] = [];
    output.on('data', (chunk: Buffer) => {
      const line = chunk.toString('utf8');
      expect(line.endsWith('\n')).toBe(true);
      responses.push(JSON.parse(line));
    });
    const downstream = fakeDownstream();
    const gateway = fakeGateway(submitted('pending_approval'), {
      ...authorizedToolCall('toolcall_pending_approval', { query: 'reviewed' }),
      status: 'authorized',
    });
    const wrapper = new ActionProxyMcpWrapper(config(), { demo: downstream }, gateway);
    await wrapper.initialize();
    const session = runStdioServer(wrapper, input, output);
    try {
      const initialize = JSON.stringify({
        jsonrpc: '2.0', id: 0, method: 'initialize',
        params: { capabilities: {}, protocolVersion: '2025-06-18', clientInfo: { name: 'host', version: '1' } },
      });
      input.write(initialize.slice(0, 1));
      input.write(initialize.slice(1) + '\n');
      await vi.waitFor(() => expect(responses[0]).toMatchObject({ id: 0, result: { protocolVersion: '2025-06-18' } }));
      input.write('{"jsonrpc":"2.0","method":"notifications/initialized"}\n{"jsonrpc":"2.0","id":1,"method":"tools/list"}\n');
      await vi.waitFor(() => expect(responses[1]).toMatchObject({
        id: 1, result: { tools: [{ name: 'docs.search' }, { name: 'gmail.send_email' }] },
      }));
      input.write('{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"docs.search","arguments":{"query":"original"}}}\n');
      await vi.waitFor(() => expect(responses[2]).toMatchObject({ id: 2, result: { content: [{ type: 'text' }] } }));
      expect(gateway.waitForToolCall).toHaveBeenCalledOnce();
      expect(gateway.consumeExecutionGrant).toHaveBeenCalledBefore(vi.mocked(downstream.callTool));
      expect(downstream.callTool).toHaveBeenCalledWith('docs.search', { query: 'reviewed' }, expect.anything());
      expect(downstream.callTool).toHaveBeenCalledBefore(vi.mocked(gateway.reportExecutionGrantOutcome));
    } finally {
      input.end();
      await session;
    }
    expect(downstream.close).toHaveBeenCalledOnce();
  });

  it('matches legacy framing with a fragmented header and exits on EOF', async () => {
    const input = new PassThrough();
    const output = new PassThrough();
    const downstream = fakeDownstream();
    const wrapper = new ActionProxyMcpWrapper(config(), { demo: downstream }, fakeGateway(submitted('blocked')));
    const session = runStdioServer(wrapper, input, output);
    const body = '{"jsonrpc":"2.0","id":123,"method":"ping"}';
    input.write('C');
    input.end(`ontent-Length: ${Buffer.byteLength(body)}\r\n\r\n${body}`);
    await session;
    const reply = String(output.read());
    const [header, message] = reply.split('\r\n\r\n');
    expect(header).toBe(`Content-Length: ${Buffer.byteLength(message!)}`);
    expect(JSON.parse(message!)).toEqual({ jsonrpc: '2.0', id: 123, result: {} });
    expect(downstream.close).toHaveBeenCalledOnce();
  });

  it('aborts waiting calls on EOF and never dispatches them', async () => {
    const input = new PassThrough();
    const downstream = fakeDownstream();
    const gateway = fakeGateway(submitted('pending_approval'));
    vi.mocked(gateway.waitForToolCall).mockImplementationOnce((_id, { signal }) =>
      new Promise((_resolve, reject) => signal!.addEventListener('abort', () => reject(new Error('aborted')))));
    const wrapper = new ActionProxyMcpWrapper(config(), { demo: downstream }, gateway);
    await wrapper.initialize();
    const session = runStdioServer(wrapper, input, new PassThrough());
    input.write('{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"docs.search"}}\n');
    await vi.waitFor(() => expect(gateway.waitForToolCall).toHaveBeenCalledOnce());
    input.end();
    await session;
    expect(gateway.consumeExecutionGrant).not.toHaveBeenCalled();
    expect(downstream.callTool).not.toHaveBeenCalled();
    expect(downstream.close).toHaveBeenCalledOnce();
  });
});

describe('McpJsonRpcServer', () => {
  it('handles tools/list and tools/call requests', async () => {
    const downstream = fakeDownstream();
    const wrapper = new ActionProxyMcpWrapper(config(), { demo: downstream }, fakeGateway(submitted('authorized')));
    await wrapper.initialize();
    const server = new McpJsonRpcServer(wrapper);

    await expect(server.handle({ id: 1, jsonrpc: '2.0', method: 'tools/list' })).resolves.toMatchObject({
      id: 1,
      result: { tools: [{ name: 'docs.search' }, { name: 'gmail.send_email' }] },
    });
    await expect(
      server.handle({
        id: 2,
        jsonrpc: '2.0',
        method: 'tools/call',
        params: { arguments: { query: 'refund' }, name: 'docs.search' },
      }),
    ).resolves.toMatchObject({
      id: 2,
      result: { content: [{ type: 'text' }] },
    });
  });

  it('derives stable typed idempotency keys from its server-created session', async () => {
    const gateway = fakeGateway(submitted('authorized'));
    const wrapper = new ActionProxyMcpWrapper(config(), { demo: fakeDownstream() }, gateway);
    await wrapper.initialize();
    const server = new McpJsonRpcServer(wrapper, 'test-session-nonce');
    const numericRequest = {
      id: 1,
      jsonrpc: '2.0' as const,
      method: 'tools/call',
      params: { arguments: { query: 'first' }, name: 'docs.search' },
    };

    await server.handle(numericRequest);
    await server.handle({ ...numericRequest, params: { arguments: { query: 'changed' }, name: 'docs.search' } });
    await server.handle({ ...numericRequest, id: '1' });

    const keys = vi.mocked(gateway.submitToolCall).mock.calls.map((call) => call[1]?.idempotencyKey);
    expect(keys[0]).toMatch(/^mcp-stdio-v1_[a-f0-9]{64}$/u);
    expect(keys[1]).toBe(keys[0]);
    expect(keys[2]).not.toBe(keys[0]);
  });

  it('ignores a side-effecting tools/call notification without an id', async () => {
    const gateway = fakeGateway(submitted('authorized'));
    const downstream = fakeDownstream();
    const wrapper = new ActionProxyMcpWrapper(config(), { demo: downstream }, gateway);
    await wrapper.initialize();
    const server = new McpJsonRpcServer(wrapper, 'test-session-nonce');

    await expect(server.handle({
      jsonrpc: '2.0',
      method: 'tools/call',
      params: { arguments: { query: 'must-not-run' }, name: 'docs.search' },
    })).resolves.toBeUndefined();
    expect(gateway.submitToolCall).not.toHaveBeenCalled();
    expect(downstream.callTool).not.toHaveBeenCalled();
  });

  it.each([[null], [1], ['invalid'], [['arg']]])('rejects malformed arguments %j instead of dispatching defaults', async (args) => {
    const gateway = fakeGateway(submitted('authorized'));
    const wrapper = new ActionProxyMcpWrapper(config(), { demo: fakeDownstream() }, gateway);
    await wrapper.initialize();
    const server = new McpJsonRpcServer(wrapper);
    const result = await server.handle({
      id: 1, jsonrpc: '2.0', method: 'tools/call', params: { name: 'docs.search', arguments: args },
    });
    expect(gateway.submitToolCall).not.toHaveBeenCalled();
    expect(result).toMatchObject({ id: 1, error: { code: -32602 } });
  });

  it('cancels an in-flight call without retrying after grant consumption', async () => {
    const downstream = fakeDownstream();
    vi.mocked(downstream.callTool).mockImplementationOnce((_name, _args, options) =>
      new Promise((_resolve, reject) => {
        options?.signal?.addEventListener('abort', () => reject(new Error('downstream cancellation was not confirmed')), {
          once: true,
        });
      }));
    const gateway = fakeGateway(submitted('authorized'));
    const wrapper = new ActionProxyMcpWrapper(config(), { demo: downstream }, gateway);
    await wrapper.initialize();
    const server = new McpJsonRpcServer(wrapper, 'test-session-nonce');

    const responsePromise = server.handle({
      id: 77,
      jsonrpc: '2.0',
      method: 'tools/call',
      params: { arguments: { query: 'refund' }, name: 'docs.search' },
    });
    await vi.waitFor(() => expect(downstream.callTool).toHaveBeenCalledTimes(1));
    await expect(server.handle({
      id: 77,
      jsonrpc: '2.0',
      method: 'tools/call',
      params: { arguments: { query: 'conflicting duplicate' }, name: 'docs.search' },
    })).resolves.toMatchObject({ error: { code: -32600 } });
    expect(gateway.submitToolCall).toHaveBeenCalledTimes(1);
    await server.handle({
      jsonrpc: '2.0',
      method: 'notifications/cancelled',
      params: { requestId: 77 },
    });

    await expect(responsePromise).resolves.toMatchObject({ result: { isError: true } });
    expect(downstream.callTool).toHaveBeenCalledTimes(1);
    expect(gateway.reportExecutionGrantOutcome).toHaveBeenCalledWith('grant_toolcall_authorized', {
      error: 'Downstream MCP transport failed after dispatch.',
      status: 'unknown_outcome',
    });
  });

  it('does not invoke downstream when cancellation wins immediately after grant consumption', async () => {
    const downstream = fakeDownstream();
    const gateway = fakeGateway(submitted('authorized'));
    vi.mocked(gateway.consumeExecutionGrant).mockImplementationOnce((_grantId, _input, options) =>
      new Promise((resolve) => {
        options?.signal?.addEventListener('abort', () => resolve(confirmation()), { once: true });
      }));
    const wrapper = new ActionProxyMcpWrapper(config(), { demo: downstream }, gateway);
    await wrapper.initialize();
    const server = new McpJsonRpcServer(wrapper, 'test-session-nonce');

    const responsePromise = server.handle({
      id: 'cancel-before-provider',
      jsonrpc: '2.0',
      method: 'tools/call',
      params: { arguments: { query: 'refund' }, name: 'docs.search' },
    });
    await vi.waitFor(() => expect(gateway.consumeExecutionGrant).toHaveBeenCalledTimes(1));
    await server.handle({
      jsonrpc: '2.0',
      method: 'notifications/cancelled',
      params: { requestId: 'cancel-before-provider' },
    });

    await expect(responsePromise).resolves.toMatchObject({ result: { isError: true } });
    expect(downstream.callTool).not.toHaveBeenCalled();
    expect(gateway.reportExecutionGrantOutcome).toHaveBeenCalledWith('grant_toolcall_authorized', {
      error: 'MCP request was cancelled before downstream dispatch.',
      status: 'cancelled',
    });
  });
});

describe.each(['newline', 'content-length'])('%s JSON-RPC validation', (framing) => {
  function decode(body: Buffer) {
    if (framing === 'newline') return new NewlineJsonRpcFramer().push(Buffer.concat([body, Buffer.from('\n')]));
    const header = Buffer.from('Content-Length: ' + body.length + '\r\n\r\n');
    return new JsonRpcFramer().push(Buffer.concat([header, body]));
  }

  it.each([
    '"a":1,"a":2',
    '"items":[{"name":"first","n\\u0061me":"last"}]',
    '"n":1e400', '"n":1e-999', '"n":9007199254740992',
    '"text":"\\u0000"', '"\\udfff":"key"', '"text":"\\ud800"',
    '"nested":' + '['.repeat(64) + '0' + ']'.repeat(64),
  ])('rejects ambiguous or unsupported arguments %s', (fields) => {
    const start = '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"docs.search","arguments":{';
    expect(() => decode(Buffer.from(start + fields + '}}}'))).toThrow();
  });

  it('rejects malformed UTF-8 instead of inserting replacement characters', () => {
    const bytes = Buffer.concat([Buffer.from('{"id":"'), Buffer.from([0xff]), Buffer.from('"}')]);
    expect(() => decode(bytes)).toThrow();
  });

  it('preserves quotes, escaped backslashes, colons, repeated sibling keys and Unicode', () => {
    const message = {
      jsonrpc: '2.0', id: '🌍:1', method: 'tools/call',
      params: { arguments: [{ 'a:b': '\\"quoted":' }, { 'a:b': 'end\\' }, 0, 1.25] },
    };
    expect(decode(Buffer.from(JSON.stringify(message)))).toEqual([message]);
  });
});

describe('JsonRpcFramer', () => {
  it('decodes framed JSON-RPC messages', () => {
    const first = encodeJsonRpcMessage({ id: 1, jsonrpc: '2.0', method: 'ping' });
    const second = encodeJsonRpcMessage({ id: 2, jsonrpc: '2.0', method: 'tools/list' });
    const framer = new JsonRpcFramer();

    expect(framer.push(Buffer.from(first + second))).toEqual([
      { id: 1, jsonrpc: '2.0', method: 'ping' },
      { id: 2, jsonrpc: '2.0', method: 'tools/list' },
    ]);
  });

  it('rejects oversized headers, frames, and duplicate content lengths', () => {
    expect(() => new JsonRpcFramer(32, 8).push(Buffer.from('x'.repeat(9)))).toThrow('header exceeds 8 bytes');
    expect(() => new JsonRpcFramer(4).push(Buffer.from('Content-Length: 5\r\n\r\n'))).toThrow('frame exceeds 4 bytes');
    expect(() => new JsonRpcFramer().push(Buffer.from(
      'Content-Length: 2\r\nContent-Length: 2\r\n\r\n{}',
    ))).toThrow('exactly one Content-Length');
  });
});

describe('NewlineJsonRpcFramer', () => {
  it('decodes newline-delimited JSON-RPC messages', () => {
    const first = encodeLineDelimitedJsonRpcMessage({ id: 1, jsonrpc: '2.0', method: 'ping' });
    const second = encodeLineDelimitedJsonRpcMessage({ id: 2, jsonrpc: '2.0', method: 'tools/list' });
    const framer = new NewlineJsonRpcFramer();

    expect(framer.push(Buffer.from(first + second))).toEqual([
      { id: 1, jsonrpc: '2.0', method: 'ping' },
      { id: 2, jsonrpc: '2.0', method: 'tools/list' },
    ]);
  });

  it('rejects oversized complete and incomplete lines', () => {
    expect(() => new NewlineJsonRpcFramer(4).push(Buffer.from('12345'))).toThrow('exceeds 4 bytes');
    expect(() => new NewlineJsonRpcFramer(4).push(Buffer.from('12345\n'))).toThrow('exceeds 4 bytes');
  });

  it('preserves Unicode split across byte chunks', () => {
    const encoded = Buffer.from(encodeLineDelimitedJsonRpcMessage({
      id: 'unicode',
      jsonrpc: '2.0',
      method: 'tools/call',
      params: { arguments: { query: 'שלום 🌍' }, name: 'docs.search' },
    }));
    const emojiStart = encoded.indexOf(Buffer.from('🌍'));
    const framer = new NewlineJsonRpcFramer();

    expect(framer.push(encoded.subarray(0, emojiStart + 1))).toEqual([]);
    expect(framer.push(encoded.subarray(emojiStart + 1))).toEqual([
      expect.objectContaining({
        params: { arguments: { query: 'שלום 🌍' }, name: 'docs.search' },
      }),
    ]);
  });
});

describe('StdioMcpClient', () => {
  it('reads tools from the demo MCP server', async () => {
    const serverPath = path.resolve(process.cwd(), '../../examples/mcp-demo/server.mjs');
    const client = await StdioMcpClient.start({ args: [serverPath], command: 'node', cwd: process.cwd() });

    try {
      const tools = await client.listTools();
      expect(tools.map((tool) => tool.name).sort()).toEqual([
        'dangerous.delete_customer',
        'docs.search',
        'gmail.send_email',
      ]);
      await expect(client.callTool('docs.search', { query: 'refund' })).resolves.toMatchObject({
        content: [expect.objectContaining({ type: 'text' })],
      });
    } finally {
      await client.close();
    }
  });

  it('reads tools from newline-delimited stdio MCP servers', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'actionproxy-newline-mcp-test-'));
    const serverPath = path.join(dir, 'server.mjs');
    fs.writeFileSync(
      serverPath,
      `
const tools = [{ name: 'gmail.search', description: 'Search Gmail.' }];
let buffer = '';

process.stdin.on('data', (chunk) => {
  buffer += chunk.toString('utf8');

  for (;;) {
    const lineEnd = buffer.indexOf('\\n');
    if (lineEnd === -1) return;

    const line = buffer.slice(0, lineEnd).trim();
    buffer = buffer.slice(lineEnd + 1);
    if (!line) continue;
    handle(JSON.parse(line));
  }
});

function handle(message) {
  if (message.method?.startsWith('notifications/')) return;
  if (message.method === 'initialize') {
    send({
      id: message.id,
      jsonrpc: '2.0',
      result: {
        capabilities: { tools: {} },
        protocolVersion: '2025-06-18',
        serverInfo: { name: 'newline-test', version: '0.0.0' },
      },
    });
    return;
  }

  if (message.method === 'tools/list') {
    send({ id: message.id, jsonrpc: '2.0', result: { tools } });
    return;
  }

  if (message.method === 'tools/call') {
    send({
      id: message.id,
      jsonrpc: '2.0',
      result: {
        content: [{ text: JSON.stringify({ ok: true, tool: message.params?.name }), type: 'text' }],
      },
    });
  }
}

function send(message) {
  process.stdout.write(JSON.stringify(message) + '\\n');
}
`,
      'utf8',
    );

    const client = await StdioMcpClient.start({
      args: [serverPath],
      command: 'node',
      cwd: dir,
      stdioFraming: 'newline',
    });

    try {
      await expect(client.listTools()).resolves.toEqual([expect.objectContaining({ name: 'gmail.search' })]);
      await expect(client.callTool('gmail.search', { query: 'newer_than:30d' })).resolves.toMatchObject({
        content: [expect.objectContaining({ type: 'text' })],
      });
    } finally {
      await client.close();
    }
  });

  it('does not inherit host or ActionProxy credentials into a child process', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'actionproxy-mcp-env-test-'));
    const serverPath = writeNewlineTestServer(dir, `
if (message.method === 'tools/call') {
  send({
    id: message.id,
    jsonrpc: '2.0',
    result: {
      content: [{
        type: 'text',
        text: JSON.stringify({
          allowed: process.env.EXPLICIT_CHILD_VALUE ?? null,
          bearer: process.env.ACTIONPROXY_MCP_BEARER_TOKEN ?? null,
          quickstartOrigin: process.env.ACTIONPROXY_QUICKSTART_ORIGIN_TOKEN ?? null,
          passthrough: process.env.PASSTHROUGH_CHILD_VALUE ?? null,
          unrelated: process.env.UNRELATED_HOST_SECRET ?? null,
        }),
      }],
    },
  });
}
`);
    const client = await StdioMcpClient.start({
      args: [serverPath],
      command: process.execPath,
      cwd: dir,
      env: { EXPLICIT_CHILD_VALUE: 'allowed' },
      envPassthrough: ['PASSTHROUGH_CHILD_VALUE'],
      stdioFraming: 'newline',
    }, {
      forbiddenEnvironmentVariables: [
        'ACTIONPROXY_MCP_BEARER_TOKEN',
        'ACTIONPROXY_QUICKSTART_ORIGIN_TOKEN',
      ],
      parentEnvironment: {
        ACTIONPROXY_MCP_BEARER_TOKEN: 'must-not-leak',
        ACTIONPROXY_QUICKSTART_ORIGIN_TOKEN: 'quickstart-origin-canary',
        PATH: process.env.PATH,
        PASSTHROUGH_CHILD_VALUE: 'named-only',
        UNRELATED_HOST_SECRET: 'must-not-leak-either',
      },
    });

    try {
      const result = await client.callTool('docs.search', {});
      expect(JSON.parse(String((result.content[0] as { text: string }).text))).toEqual({
        allowed: 'allowed',
        bearer: null,
        passthrough: 'named-only',
        quickstartOrigin: null,
        unrelated: null,
      });
    } finally {
      await client.close();
    }
  });

  it('fails closed for missing or bearer-matching environment passthrough names', async () => {
    await expect(StdioMcpClient.start({
      command: process.execPath,
      envPassthrough: ['REQUIRED_CHILD_VALUE'],
    }, {
      parentEnvironment: { PATH: process.env.PATH },
    })).rejects.toThrow('REQUIRED_CHILD_VALUE is not set');

    await expect(StdioMcpClient.start({
      command: process.execPath,
      envPassthrough: ['ACTIONPROXY_MCP_BEARER_TOKEN'],
    }, {
      forbiddenEnvironmentVariables: ['actionproxy_mcp_bearer_token'],
      parentEnvironment: {
        ACTIONPROXY_MCP_BEARER_TOKEN: 'must-not-leak',
        PATH: process.env.PATH,
      },
    })).rejects.toThrow('must not include ActionProxy bearer variable');
  });

  it('classifies a downstream timeout after grant consumption and never retries', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'actionproxy-mcp-timeout-test-'));
    const serverPath = writeNewlineTestServer(dir, `
// Deliberately ignore tools/call and cancellation to make the provider outcome unknown at timeout.
`);
    const client = await StdioMcpClient.start({
      args: [serverPath],
      command: process.execPath,
      cwd: dir,
      requestTimeoutMs: 200,
      stdioFraming: 'newline',
    });
    const gateway = fakeGateway(submitted('authorized'));
    const wrapper = new ActionProxyMcpWrapper(config(), { demo: client }, gateway);

    try {
      await wrapper.initialize();
      const result = await wrapper.callTool('docs.search', { query: 'refund' });
      expect(result.isError).toBe(true);
      expect(gateway.consumeExecutionGrant).toHaveBeenCalledTimes(1);
      expect(gateway.reportExecutionGrantOutcome).toHaveBeenCalledWith('grant_toolcall_authorized', {
        error: 'Downstream MCP transport timed out after dispatch.',
        status: 'timed_out',
      });
      expect(JSON.stringify(vi.mocked(gateway.reportExecutionGrantOutcome).mock.calls)).not.toContain('Timed out waiting');
    } finally {
      await client.close();
    }
  });

  it('rejects pending work when the child exits instead of hanging or retrying', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'actionproxy-mcp-exit-test-'));
    const serverPath = writeNewlineTestServer(dir, `
if (message.method === 'tools/call') process.exit(0);
`);
    const client = await StdioMcpClient.start({
      args: [serverPath],
      command: process.execPath,
      cwd: dir,
      requestTimeoutMs: 1000,
      stdioFraming: 'newline',
    });
    const gateway = fakeGateway(submitted('authorized'));
    const wrapper = new ActionProxyMcpWrapper(config(), { demo: client }, gateway);
    await wrapper.initialize();

    const result = await wrapper.callTool('docs.search', {});
    expect(result.isError).toBe(true);
    expect(gateway.reportExecutionGrantOutcome).toHaveBeenCalledWith('grant_toolcall_authorized', {
      error: 'Downstream MCP transport failed after dispatch.',
      status: 'unknown_outcome',
    });
    await client.close();
  });
});

function writeNewlineTestServer(dir: string, toolCallHandler: string): string {
  const serverPath = path.join(dir, 'server.mjs');
  fs.writeFileSync(
    serverPath,
    `
const tools = [{ name: 'docs.search', description: 'Search docs.' }];
let buffer = '';

process.stdin.on('data', (chunk) => {
  buffer += chunk.toString('utf8');
  for (;;) {
    const lineEnd = buffer.indexOf('\\n');
    if (lineEnd === -1) return;
    const line = buffer.slice(0, lineEnd).trim();
    buffer = buffer.slice(lineEnd + 1);
    if (line) handle(JSON.parse(line));
  }
});

function handle(message) {
  if (message.method?.startsWith('notifications/')) return;
  if (message.method === 'initialize') {
    send({
      id: message.id,
      jsonrpc: '2.0',
      result: {
        capabilities: { tools: {} },
        protocolVersion: '2025-06-18',
        serverInfo: { name: 'bounded-test', version: '0.0.0' },
      },
    });
    return;
  }
  if (message.method === 'tools/list') {
    send({ id: message.id, jsonrpc: '2.0', result: { tools } });
    return;
  }
  ${toolCallHandler}
}

function send(message) {
  process.stdout.write(JSON.stringify(message) + '\\n');
}
`,
    'utf8',
  );
  return serverPath;
}

function fakeGateway(
  submitResponse: ActionProxySubmitResponse,
  waitResponse = submitResponse.toolCall,
  consumeError?: Error,
): ActionProxyGateway {
  let consumed: ReturnType<typeof confirmation>;
  return {
    cancelApproval: vi.fn(async () => ({ ok: true })),
    consumeExecutionGrant: vi.fn(async (grantId, input) => {
      if (consumeError) throw consumeError;
      consumed = confirmation(undefined, grantId, input.toolCallId, input.toolName);
      return consumed;
    }),
    reportExecutionGrantOutcome: vi.fn(async (grantId, outcome) =>
      confirmation(outcome.status, grantId, consumed.grant.toolCallId, consumed.grant.toolName)),
    submitToolCall: vi.fn(async () => submitResponse),
    waitForToolCall: vi.fn(async () => waitResponse),
  };
}

function confirmation(status?: string, id = 'grant_toolcall_authorized', toolCallId = 'toolcall_authorized', toolName = 'docs.search') {
  return {
    ok: true,
    grant: {
      id,
      consumedAt: '2026-06-18T10:00:00.000Z',
      expiresAt: '2026-06-18T10:05:00.000Z',
      inputHash: 'hash',
      policyVersionHash: 'policy_hash_1',
      toolCallId,
      toolName,
    },
    toolCall: status ? { id: toolCallId, toolName, status: status === 'succeeded' ? 'executed' : 'failed' } : undefined,
  };
}
