import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import type { ActionReceiptRecord, ApprovalRecord, AuthContext, ExecutionGrantRecord, ToolCallRecord } from '../models';
import { redactToolCallResult, type RedactionOptions } from '../security/redaction';
import { requireScope } from '../security/scopes';
import { isModelVisibleResultWithheld, WITHHELD_MODEL_RESULT_MESSAGE } from '../security/result-visibility';
import type { Store } from '../storage/store';
import { authContext } from './route-utils';

const authorizedActionStatuses = ['all', 'completed', 'consumed', 'expired', 'failed', 'stale', 'waiting'] as const;
type AuthorizedActionFilter = (typeof authorizedActionStatuses)[number];
type AuthorizedActionStatus = Exclude<AuthorizedActionFilter, 'all'>;

export interface AuthorizedActionRouteOptions {
  currentPolicyHash?: () => string;
  redaction?: RedactionOptions;
  /** Edition-owned, server-derived fields. Core summary fields always win on key collisions. */
  projectAuthorizedAction?: (context: {
    approval?: ApprovalRecord;
    auth: AuthContext;
    grant: ExecutionGrantRecord;
    receipt?: ActionReceiptRecord;
    status: AuthorizedActionStatus;
    toolCall: ToolCallRecord;
  }) => Promise<Record<string, unknown> | undefined>;
}

const authorizedActionsQuerySchema = z.object({
  limit: z.coerce.number().int().min(1).max(1000).default(100),
  status: z.enum(authorizedActionStatuses).default('waiting'),
});

export async function registerAuthorizedActionRoutes(
  app: FastifyInstance,
  store: Store,
  options: AuthorizedActionRouteOptions = {},
): Promise<void> {
  app.get('/v1/authorized-actions', { config: { rateLimit: app.gatewayRateLimit } }, async (request, reply) => {
    const auth = requireScope(authContext(request), 'tool_call:read');
    const parsed = authorizedActionsQuerySchema.safeParse(request.query);
    if (!parsed.success) return reply.status(400).send({ error: 'invalid_request', details: parsed.error.flatten() });
    const query = parsed.data;
    const policyHash = options.currentPolicyHash?.();
    const rows: Array<ReturnType<typeof toAuthorizedActionSummary>> = [];
    const availableAt = query.status === 'waiting' ? new Date().toISOString() : undefined;
    let before: Pick<ExecutionGrantRecord, 'createdAt' | 'id'> | undefined;
    while (rows.length < query.limit) {
      // Receipts and actions determine the final status. Continue seeking until
      // the requested number of matching grants is visible or history ends.
      const pageSize = Math.min(100, query.limit - rows.length);
      const grants = await store.listExecutionGrants({
        availableAt,
        before,
        limit: pageSize,
        workspaceId: auth.scopes.includes('*') ? undefined : auth.workspaceId,
      });

      const page = await Promise.all(
        grants.map(async (grant) => {
          if (!visibleForWorkspace(grant.workspaceId, auth)) return undefined;
          const toolCall = await store.getToolCall(grant.toolCallId);
          if (!toolCall || !visibleForWorkspace(toolCall.workspaceId, auth)) return undefined;
          const [approval, receipt] = await Promise.all([
            store.getApprovalByToolCallId(grant.toolCallId),
            grant.receiptId ? store.getActionReceipt(grant.receiptId) : store.getActionReceiptByToolCallId(grant.toolCallId),
          ]);
          const status = authorizedActionStatus(grant, receipt, toolCall, approval, policyHash);
          if (query.status !== 'all' && status !== query.status) return undefined;
          const extensionFields = await options.projectAuthorizedAction?.({
            approval,
            auth,
            grant,
            receipt,
            status,
            toolCall,
          });
          return {
            ...extensionFields,
            ...toAuthorizedActionSummary({ approval, grant, receipt, redaction: options.redaction, status, toolCall }),
          };
        }),
      );
      for (const row of page) if (row) rows.push(row);
      const last = grants.at(-1);
      if (!last || grants.length < pageSize) break;
      before = { createdAt: last.createdAt, id: last.id };
    }

    return { authorizedActions: rows };
  });
}

function authorizedActionStatus(
  grant: ExecutionGrantRecord,
  receipt: ActionReceiptRecord | undefined,
  toolCall: ToolCallRecord,
  approval?: ApprovalRecord,
  policyHash?: string,
): AuthorizedActionStatus {
  if (receipt?.outcome?.status === 'failed' || toolCall.status === 'failed') return 'failed';
  if (receipt?.outcome?.status === 'succeeded' || toolCall.status === 'executed') return 'completed';
  if (grant.consumedAt) return 'consumed';
  const now = Date.now();
  if ([grant.expiresAt, receipt?.expiresAt, approval?.authorization?.expiresAt]
    .some((date) => date !== undefined && !(Date.parse(date) > now))) return 'expired';
  if (policyHash && grant.policyVersionHash && grant.policyVersionHash !== policyHash) return 'stale';
  return 'waiting';
}

function toAuthorizedActionSummary(input: {
  approval?: ApprovalRecord;
  grant: ExecutionGrantRecord;
  receipt?: ActionReceiptRecord;
  redaction?: RedactionOptions;
  status: AuthorizedActionStatus;
  toolCall: ToolCallRecord;
}) {
  const withholdModelResult = isModelVisibleResultWithheld(input.toolCall);
  return {
    approval: input.approval
      ? {
          approvedBy: input.approval.approvedBy,
          createdAt: input.approval.createdAt,
          id: input.approval.id,
          rejectedBy: input.approval.rejectedBy,
          status: input.approval.status,
          toolCallId: input.approval.toolCallId,
          updatedAt: input.approval.updatedAt,
        }
      : undefined,
    grant: {
      approvedEnvelopeHash: input.grant.approvedEnvelopeHash,
      approvedInputHash: input.grant.approvedInputHash,
      consumedAt: input.grant.consumedAt,
      createdAt: input.grant.createdAt,
      expiresAt: input.grant.expiresAt,
      id: input.grant.id,
      inputHash: input.grant.inputHash,
      policyVersionHash: input.grant.policyVersionHash,
      receiptHash: input.grant.receiptHash,
      receiptId: input.grant.receiptId,
      toolCallId: input.grant.toolCallId,
      toolName: input.grant.toolName,
    },
    receipt: input.receipt
      ? {
          approvedEnvelopeHash: input.receipt.approvedEnvelopeHash,
          approvedInputHash: input.receipt.approvedInputHash,
          decisionActor: input.receipt.decisionActor,
          decisionKind: input.receipt.decisionKind,
          id: input.receipt.id,
          issuedAt: input.receipt.issuedAt,
          originalEnvelopeHash: input.receipt.originalEnvelopeHash,
          originalInputHash: input.receipt.originalInputHash,
          outcome: input.receipt.outcome
            ? {
                error: input.toolCall.resultWithheld && input.receipt.outcome.error
                  ? WITHHELD_MODEL_RESULT_MESSAGE
                  : input.receipt.outcome.error,
                recordedAt: input.receipt.outcome.recordedAt,
                recordedBy: input.receipt.outcome.recordedBy,
                result: input.toolCall.resultWithheld || !input.receipt.outcome.result
                  ? undefined
                  : redactToolCallResult(input.receipt.outcome.result, input.redaction),
                status: input.receipt.outcome.status,
              }
            : undefined,
          policyVersionHash: input.receipt.policyVersionHash,
          receiptHash: input.receipt.receiptHash,
          reviewHash: input.receipt.reviewHash,
          toolCallId: input.receipt.toolCallId,
          toolName: input.receipt.toolName,
          version: input.receipt.version,
      }
      : undefined,
    status: input.status,
    toolCall: {
      actionEnvelopeHash: input.toolCall.actionEnvelopeHash,
      agentId: input.toolCall.agentId,
      createdAt: input.toolCall.createdAt,
      decision: input.toolCall.decision,
      error: withholdModelResult ? WITHHELD_MODEL_RESULT_MESSAGE : input.toolCall.error,
      id: input.toolCall.id,
      inputHash: input.toolCall.inputHash,
      policyReason: input.toolCall.policyReason,
      policyVersionHash: input.toolCall.policyVersionHash,
      requestedBy: input.toolCall.requestedBy,
      risk: input.toolCall.risk,
      status: input.toolCall.status,
      toolName: input.toolCall.toolName,
      updatedAt: input.toolCall.updatedAt,
    },
  };
}

function visibleForWorkspace(workspaceId: string | undefined, auth: AuthContext): boolean {
  return !workspaceId || workspaceId === auth.workspaceId || auth.scopes.includes('*');
}
