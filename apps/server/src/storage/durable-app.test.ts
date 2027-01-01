import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import type { FastifyInstance } from 'fastify';
import { buildApp } from '../app';
import type { AuditEvent } from '../models';
import { hashJson } from '../security/crypto';

const describeIfSqlite = hasSqliteCli() ? describe : describe.skip;
let app: FastifyInstance | undefined;

afterEach(async () => {
  await app?.close();
  app = undefined;
});

describe('local dev app storage', () => {
  it('keeps the approver directory across memory-mode app restarts', async () => {
    const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'actionproxy-local-dev-app-test-'));

    app = await makeMemoryApp(dataDir);
    const created = await app.inject({
      method: 'POST',
      payload: { displayName: 'Alice Manager', email: 'alice@example.com', defaultApprover: true },
      url: '/v1/approvers/users',
    });
    expect(created.statusCode).toBe(201);
    const userId = created.json().user.id as string;
    await app.close();

    app = await makeMemoryApp(dataDir);
    const listed = await app.inject({ method: 'GET', url: '/v1/approvers' });

    expect(listed.statusCode).toBe(200);
    expect(listed.json().users).toEqual([
      expect.objectContaining({
        defaultApprover: true,
        displayName: 'Alice Manager',
        email: 'alice@example.com',
        id: userId,
      }),
    ]);
  });
});

describeIfSqlite('durable app storage', () => {
  it('keeps approval and audit state across app restarts with sqlite storage', async () => {
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'actionproxy-sqlite-app-test-'));
    const sqlitePath = path.join(tempDir, 'actionproxy.sqlite');

    app = await makeSqliteApp(tempDir, sqlitePath);
    const submitted = await app.inject({
      method: 'POST',
      payload: {
        agentId: 'demo-agent',
        input: { body: 'Thanks', subject: 'Update', to: 'customer@example.com' },
        reason: 'Send email',
        requestedBy: 'dev@example.com',
        toolName: 'gmail.send_email',
      },
      url: '/v1/tool-calls',
    });
    const submittedBody = submitted.json();
    const approvalId = submittedBody.approval.id as string;
    await app.close();

    app = await makeSqliteApp(tempDir, sqlitePath);
    const pending = await app.inject({ method: 'GET', url: '/v1/approvals/pending' });
    const audit = await app.inject({ method: 'GET', url: '/v1/audit?limit=20' });

    expect(pending.json().approvals).toMatchObject([{ id: approvalId, status: 'pending' }]);
    expect(audit.json().events).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ approvalId, type: 'approval.created' }),
        expect.objectContaining({ toolCallId: submittedBody.id, type: 'policy.require_approval' }),
      ]),
    );

    const approved = await app.inject({
      method: 'POST',
      payload: { approvedBy: 'manager@example.com' },
      url: `/v1/approvals/${approvalId}/approve`,
    });

    expect(approved.statusCode).toBe(200);
    expect(approved.json().toolCall).toMatchObject({
      result: { ok: true, tool: 'gmail.send_email', to: 'customer@example.com' },
      status: 'executed',
    });
  });

  it('repairs a missing receipt event after restart without dispatching an edited grant again', async ({ onTestFinished }) => {
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'actionproxy-sqlite-grant-'));
    onTestFinished(() => fs.rmSync(tempDir, { recursive: true, force: true }));
    const sqlitePath = path.join(tempDir, 'actionproxy.sqlite');
    const open = () => makeSqliteApp(tempDir, sqlitePath);
    const originalInput = { content: 'Draft' };
    const editedInput = { content: 'Reviewed ✓', tags: ['support'] };
    const proposal = {
      headers: { 'idempotency-key': 'one-note' },
      method: 'POST' as const,
      payload: {
        action: { executionMode: 'external_grant' },
        agentId: 'assistant',
        input: originalInput,
        reason: 'Write a support note',
        toolName: 'notes.write',
      },
      url: '/v1/tool-calls',
    };

    app = await open();
    const submitted = await app.inject(proposal);
    expect(submitted.statusCode).toBe(200);
    const { id, approval } = submitted.json();
    const review = `/v1/approvals/${approval.id}`;
    const { reviewHash } = (await app.inject(`${review}/review`)).json();
    expect(reviewHash).toEqual(expect.any(String));
    const approved = await app.inject({
      method: 'POST',
      payload: { approvedBy: 'manager@example.com', reviewHash, inputDecision: { mode: 'edited', input: editedInput } },
      url: `${review}/approve`,
    });
    const { toolCall } = approved.json();
    expect(toolCall).toMatchObject({ id, input: editedInput, status: 'authorized' });
    const { grant } = toolCall.result;
    const base = `/v1/execution-grants/${grant.id}`;
    const binding = { toolCallId: id, toolName: proposal.payload.toolName, policyVersionHash: grant.policyVersionHash };
    const consume = { method: 'POST' as const, url: `${base}/consume`, payload: { ...binding, input: editedInput } };
    await app.close();

    app = await open();
    expect((await app.inject({ ...consume, payload: { ...binding, input: originalInput } })).statusCode).toBe(403);
    expect((await app.inject(consume)).statusCode).toBe(200);
    await app.close();

    app = await open();
    expect((await app.inject(consume)).statusCode).toBe(409);
    // Lose one audit write while the attempt and the receipt still commit.
    execFileSync('sqlite3', [sqlitePath, `
      CREATE TRIGGER omit_receipt BEFORE INSERT ON audit_events
      WHEN NEW.type = 'receipt.outcome_recorded' BEGIN SELECT RAISE(IGNORE); END;
    `]);
    const outcome = { status: 'succeeded', result: { noteId: 'note_1' } };
    const report = { method: 'POST' as const, url: `${base}/outcome`, payload: outcome };
    const recorded = (await app.inject(report)).json().receipt;
    expect(recorded).toMatchObject({ id: grant.receiptId, outcome });
    const audit = `/v1/audit/export?toolCallId=${id}`;
    const before: AuditEvent[] = (await app.inject(audit)).json().events;
    expect(before.some((event) => event.type === 'receipt.outcome_recorded')).toBe(false);
    expect(before.filter((event) => event.type === 'approval.approved')).toMatchObject([
      { approvalId: approval.id, data: { originalInput, editedInput, reviewHash } },
    ]);
    await app.close();

    execFileSync('sqlite3', [sqlitePath, 'DROP TRIGGER omit_receipt;']);
    app = await open();
    const receipt = (await app.inject(`/v1/receipts/${grant.receiptId}`)).json().receipt;
    expect(receipt).toMatchObject({
      toolCallId: id, originalInputHash: hashJson(originalInput), approvedInputHash: hashJson(editedInput),
      outcome: recorded.outcome,
    });
    expect((await app.inject(report)).json().receipt.outcome).toEqual(receipt.outcome);
    const conflict = { ...outcome, result: { noteId: 'note_2' } };
    expect((await app.inject({ ...report, payload: conflict })).statusCode).toBe(409);
    expect((await app.inject(proposal)).json()).toMatchObject({
      id, status: 'executed', result: { externalExecutionOutcome: outcome.result },
    });
    const attempts = (await app.inject(`/v1/tool-calls/${id}/execution-attempts`)).json().attempts;
    expect(attempts).toMatchObject([{
      grantId: grant.id,
      inputHash: hashJson(editedInput),
      outcome: { resultHash: hashJson(outcome.result) },
      state: 'succeeded',
    }]);
    for (const type of ['execution.attempt_dispatched', 'execution.attempt_completed']) {
      expect(before.filter((event) => event.type === type)).toMatchObject([
        { data: { attemptId: attempts[0].id, grantId: grant.id } },
      ]);
    }
    const events: AuditEvent[] = (await app.inject(audit)).json().events;
    expect(events).toHaveLength(before.length + 1);
    expect(events.slice(1)).toEqual(before);
    expect(events[0]).toMatchObject({
      type: 'receipt.outcome_recorded', data: { grantId: grant.id, receiptId: receipt.id, result: outcome.result },
    });
    const verification = (await app.inject('/v1/audit/verify')).json();
    expect(verification).toMatchObject({ valid: true, partial: false });
    expect(verification.checked).toBeGreaterThanOrEqual(events.length);
  }, 30_000);
});

async function makeMemoryApp(dataDir: string): Promise<FastifyInstance> {
  return buildApp({
    dataDir,
    host: '127.0.0.1',
    localExecution: { mode: 'mock' },
    logLevel: 'silent',
    policyPath: path.resolve('src/policies/default.policy.yaml'),
    port: 0,
    storage: {
      mode: 'memory',
      sqlitePath: path.join(dataDir, 'actionproxy.sqlite'),
    },
  });
}

async function makeSqliteApp(dataDir: string, sqlitePath: string): Promise<FastifyInstance> {
  return buildApp({
    dataDir,
    host: '127.0.0.1',
    localExecution: { mode: 'mock' },
    logLevel: 'silent',
    policyPath: path.resolve('src/policies/default.policy.yaml'),
    port: 0,
    storage: {
      mode: 'sqlite',
      sqlitePath,
    },
  });
}

function hasSqliteCli(): boolean {
  try {
    execFileSync('sqlite3', ['-version'], { stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
}
