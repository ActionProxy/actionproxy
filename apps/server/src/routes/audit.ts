import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import type { AuditEvent } from '../models';
import { verifyAuditStore } from '../security/audit-chain';
import { redactPolicyEvidence, redactToolCallResult, type RedactionOptions } from '../security/redaction';
import { requireScope } from '../security/scopes';
import type { AuditStore } from '../storage/audit-store';
import { noopTelemetry, type TelemetryRecorder } from '../telemetry/telemetry';
import { authContext } from './route-utils';

export async function registerAuditRoutes(
  app: FastifyInstance,
  auditStore: AuditStore,
  redaction: RedactionOptions = {},
  telemetry: TelemetryRecorder = noopTelemetry,
): Promise<void> {
  app.get('/v1/audit', async (request, reply) => {
    const auth = requireScope(authContext(request), 'audit:read');
    const parsed = auditQuerySchema.safeParse(request.query);
    if (!parsed.success) return reply.status(400).send({ error: 'invalid_audit_query', message: parsed.error.message });
    const query = parsed.data;
    const events = await auditStore.list(query.limit ?? 100, {
      from: query.from,
      to: query.to,
      toolCallId: query.toolCallId,
      workspaceId: auth.scopes.includes('*') ? undefined : auth.workspaceId,
    });
    const visibleEvents = visibleAuditEvents(events, auth.workspaceId, auth.scopes, redaction);

    if (query.format === 'siem') {
      reply.header('content-type', 'application/x-ndjson');
      return visibleEvents.map((event) => JSON.stringify(toSiemEvent(event))).join('\n');
    }

    return { events: visibleEvents };
  });

  app.get('/v1/audit/export', async (request, reply) => {
    const auth = requireScope(authContext(request), 'audit:read');
    const parsed = auditExportQuerySchema.safeParse(request.query);
    if (!parsed.success) return reply.status(400).send({ error: 'invalid_audit_query', message: parsed.error.message });
    const query = parsed.data;
    const events = await auditStore.list('all', {
      from: query.from,
      to: query.to,
      toolCallId: query.toolCallId,
      workspaceId: auth.scopes.includes('*') ? undefined : auth.workspaceId,
    });
    const visibleEvents = visibleAuditEvents(events, auth.workspaceId, auth.scopes, redaction);
    const exportedAt = new Date().toISOString();
    const format = query.format ?? 'json';
    const extension = format === 'siem' ? 'ndjson' : 'json';
    reply.header('content-disposition', `attachment; filename="${auditExportFilename(exportedAt, extension)}"`);

    if (format === 'siem') {
      reply.header('content-type', 'application/x-ndjson');
      return visibleEvents.map((event) => JSON.stringify(toSiemEvent(event))).join('\n');
    }

    return {
      count: visibleEvents.length,
      events: visibleEvents,
      exportedAt,
      filters: {
        from: query.from,
        toolCallId: query.toolCallId,
        to: query.to,
      },
    };
  });

  app.get('/v1/audit/verify', async (request, reply) => {
    const auth = requireScope(authContext(request), 'audit:read');
    const parsed = auditVerifyQuerySchema.safeParse(request.query);
    if (!parsed.success) return reply.status(400).send({ error: 'invalid_audit_query', message: parsed.error.message });
    const query = parsed.data;
    const result = await verifyAuditStore(auditStore, query.limit ?? 10_000);
    void telemetry.recordLifecycle('audit.verify', {
      'audit.checked': result.checked,
      'audit.error_count': result.errors.length,
      'audit.valid': result.valid,
      'workspace.id': auth.workspaceId,
    }).catch(() => undefined);
    return result;
  });
}

// All stores compare normalized UTC timestamp strings. Comparing the raw
// query strings would invert some offset ranges and drop exact boundaries.
const isoDateStringSchema = z.union([z.iso.date(), z.iso.datetime({ offset: true })])
  .refine((value) => Number.isFinite(Date.parse(value)), 'Expected an ISO date or timestamp.')
  .transform((value) => new Date(value).toISOString());

const auditVerifyQuerySchema = z.object({
  limit: z.coerce.number().int().min(1).max(10000).optional(),
}).strict();

const auditQueryBaseSchema = z.object({
  format: z.enum(['json', 'siem']).optional(),
  from: isoDateStringSchema.optional(),
  limit: z.coerce.number().int().min(1).max(5000).optional(),
  toolCallId: z.string().min(1).optional(),
  to: isoDateStringSchema.optional(),
}).strict();

const validAuditRange = {
  message: '`from` must be before or equal to `to`.',
  path: ['from'],
};

const auditQuerySchema = auditQueryBaseSchema.refine((input) => !input.from || !input.to || input.from <= input.to, validAuditRange);

const auditExportQuerySchema = auditQueryBaseSchema
  .omit({ limit: true })
  .refine((input) => !input.from || !input.to || input.from <= input.to, validAuditRange);

function visibleAuditEvents(
  events: AuditEvent[],
  workspaceId: string,
  scopes: string[],
  redaction: RedactionOptions,
): AuditEvent[] {
  // Approval events and the submitted envelope carry copies of the same
  // arguments. Apply input paths to each copy before either export format.
  const fields = [...(redaction.fields ?? [])];
  for (const name of redaction.fields ?? []) {
    if (!name.trim().startsWith('input.')) continue;
    const suffix = name.trim().slice('input'.length);
    for (const root of ['actionEnvelope.input', 'originalInput', 'editedInput', 'remediation.input']) {
      fields.push(root + suffix);
    }
  }
  const options = { ...redaction, fields };
  return events
    .filter((event) => !event.workspaceId || event.workspaceId === workspaceId || scopes.includes('*'))
    .map((event) => redactAuditEvent(event, options));
}

function auditExportFilename(exportedAt: string, extension: 'json' | 'ndjson'): string {
  return `actionproxy-audit-${exportedAt.replace(/[:.]/g, '-')}.${extension}`;
}

function redactAuditEvent(event: AuditEvent, redaction: RedactionOptions): AuditEvent {
  const data = redactPolicyEvidence(event.data, redaction);
  return {
    ...event,
    data: event.type === 'tool_call.authorized' && isJsonObject(data.result)
      ? { ...data, result: redactToolCallResult(data.result) }
      : data,
  };
}

function isJsonObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function toSiemEvent(event: AuditEvent): Record<string, unknown> {
  return {
    actionproxy_event_hash: event.eventHash,
    actionproxy_previous_event_hash: event.previousEventHash,
    actionproxy_type: event.type,
    actor: event.actor,
    approval_id: event.approvalId,
    event_id: event.id,
    input_hash: event.inputHash,
    policy_version_hash: event.policyVersionHash,
    policy_version_id: event.policyVersionId,
    timestamp: event.timestamp,
    tool_call_id: event.toolCallId,
    workspace_id: event.workspaceId,
    ...event.data,
  };
}
