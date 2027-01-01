import { once } from 'node:events';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it, onTestFinished, vi } from 'vitest';
import { EmailService } from './email-service';
import type { ApprovalRecord, ToolCallRecord } from '../../models';

const now = '2026-06-19T10:00:00.000Z';

describe('EmailService', () => {
  it('writes approval notifications to the local outbox with a redacted payload', async () => {
    const outboxDir = fs.mkdtempSync(path.join(os.tmpdir(), 'actionproxy-email-outbox-test-'));
    const service = new EmailService({
      approvalRecipient: 'approvals@example.com',
      from: 'actionproxy@example.com',
      outboxDir,
      publicBaseUrl: 'https://actionproxy.example/console',
      transport: 'outbox',
    });

    const [result] = await service.notifyApprovalRequired({
      approval: approval(),
      toolCall: toolCall(),
    });
    if (!result || result.status !== 'sent') throw new Error('Expected sent delivery');
    const outboxPath = (result.data as { outboxPath?: string }).outboxPath;
    if (!outboxPath) throw new Error('Expected outbox path');
    const message = JSON.parse(fs.readFileSync(outboxPath, 'utf8')) as { text: string; to: string };

    expect(result).toMatchObject({
      destination: 'approvals@example.com',
      messageId: expect.stringContaining('approval_1'),
    });
    expect(message.to).toBe('approvals@example.com');
    expect(message.text).toContain('https://actionproxy.example/console/#/approvals/approval_1');
    expect(message.text).not.toContain('127.0.0.1:5173');
    expect(message.text).toContain('"apiToken": "[redacted]"');
    expect(message.text).not.toContain('secret-token');
  });

  it('delivers one redacted SMTP message with a review link and dot-stuffed CRLF lines', async () => {
    const { service, sessions } = await smtpFixture();
    const [result] = await service.notifyApprovalRequired({
      approval: approval(),
      toolCall: toolCall({ reason: 'Review\r\n.\n.follow-up\u2028.more\u2029.end' }),
    });

    if (!result || result.status !== 'sent') throw new Error('Expected sent delivery');
    expect(result).toMatchObject({ destination: 'approvals@example.com', data: { transport: 'smtp' } });
    expect(sessions).toHaveLength(1);
    const [lines = []] = sessions;
    expect(lines.slice(0, 4)).toEqual([
      'EHLO actionproxy.local',
      'MAIL FROM:<actionproxy@example.com>',
      'RCPT TO:<approvals@example.com>',
      'DATA',
    ]);
    expect(lines).toEqual(expect.arrayContaining([
      'From: actionproxy@example.com',
      'To: approvals@example.com',
      'Subject: ActionProxy approval required: gmail.send_email',
      `Message-ID: ${result.messageId}`,
    ]));
    expect(lines.slice(-2)).toEqual(['.', 'QUIT']);
    const wire = lines.join('\r\n');
    expect(wire).toContain('Reason: Review\r\n..\r\n..follow-up\u2028.more\u2029.end\r\n');
    expect(lines.every((line) => !/[\r\n]/.test(line))).toBe(true);
    expect(wire).toContain('https://actionproxy.example/console/#/approvals/approval_1');
    expect(wire).toContain('"apiToken": "[redacted]"');
    expect(wire).not.toContain('secret-token');
  });

  it('isolates a refused SMTP recipient without sending that recipient the payload', async () => {
    const { service, sessions } = await smtpFixture();
    const results = await service.notifyApprovalRequired({
      approval: approval(),
      recipients: ['declined', 'reviewer'].map((userId) => ({
        displayName: userId,
        email: `${userId}@example.com`,
        groups: [],
        principalId: userId,
        userId,
      })),
      toolCall: toolCall(),
    });

    expect(results).toMatchObject([
      { recipientUserId: 'declined', status: 'failed', error: expect.stringContaining('550') },
      { recipientUserId: 'reviewer', status: 'sent', destination: 'reviewer@example.com' },
    ]);
    expect(sessions).toHaveLength(2);
    const deliveries = sessions.filter((lines) => lines.includes('DATA'));
    expect(deliveries).toHaveLength(1);
    expect(deliveries[0]).toContain('RCPT TO:<reviewer@example.com>');
    expect(deliveries[0]).toContain('To: reviewer@example.com');
    expect(deliveries[0]?.join('\n')).not.toContain('declined@example.com');
  });

  it('reports failure if SMTP disconnects before accepting the message', async () => {
    const { service, sessions } = await smtpFixture('disconnect-before-acceptance');
    const results = await service.notifyApprovalRequired({ approval: approval(), toolCall: toolCall() });

    expect(results).toMatchObject([{ status: 'failed', error: expect.stringMatching(/SMTP.*closed/i) }]);
    expect(sessions).toHaveLength(1);
    expect(sessions[0]?.at(-1)).toBe('.');
  });

  it('keeps an accepted message sent when SMTP closes on QUIT without a reply', async () => {
    const { service, sessions } = await smtpFixture('disconnect-on-quit');
    const results = await service.notifyApprovalRequired({ approval: approval(), toolCall: toolCall() });

    expect(results).toMatchObject([{ status: 'sent', messageId: expect.any(String) }]);
    expect(sessions).toHaveLength(1);
    expect(sessions[0]?.slice(-2)).toEqual(['.', 'QUIT']);
  });

  it.each(['silent-before-acceptance', 'silent-on-quit'] as const)('bounds the wait for an SMTP reply (%s)', async (fault) => {
    const { service, sessions, silent } = await smtpFixture(fault);
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    onTestFinished(() => { vi.useRealTimers(); });
    const delivery = service.notifyApprovalRequired({ approval: approval(), toolCall: toolCall() });
    await silent;
    if (fault === 'silent-before-acceptance') {
      await vi.advanceTimersByTimeAsync(30_000);
      expect(await delivery).toMatchObject([{ status: 'failed', error: expect.stringMatching(/SMTP.*timed out/i) }]);
      expect(sessions[0]?.at(-1)).toBe('.');
    } else {
      await vi.advanceTimersByTimeAsync(1_000);
      expect(await delivery).toMatchObject([{ status: 'sent', messageId: expect.any(String) }]);
      expect(sessions[0]?.slice(-2)).toEqual(['.', 'QUIT']);
    }
    expect(sessions).toHaveLength(1);
  });
});

type SmtpFault = 'disconnect-before-acceptance' | 'disconnect-on-quit' | 'silent-before-acceptance' | 'silent-on-quit';

async function smtpFixture(fault?: SmtpFault) {
  let stopReplying: () => void;
  const silent = new Promise<void>((resolve) => { stopReplying = resolve; });
  const sessions: string[][] = [];
  const sockets = new Set<net.Socket>();
  const server = net.createServer((socket) => {
    sockets.add(socket);
    socket.on('close', () => sockets.delete(socket));
    const lines: string[] = [];
    sessions.push(lines);
    let pending = '';
    let inData = false;
    socket.setEncoding('utf8');
    socket.on('data', (chunk) => {
      const received = (pending + chunk).split('\r\n');
      pending = received.pop() ?? '';
      for (const line of received) {
        lines.push(line);
        if (inData) {
          if (line !== '.') continue;
          inData = false;
          if (fault === 'disconnect-before-acceptance') return socket.end();
          if (fault === 'silent-before-acceptance') return stopReplying();
          socket.write('250 queued\r\n');
        } else if (line.startsWith('EHLO ')) socket.write('250-localhost\r\n250 OK\r\n');
        else if (line === 'RCPT TO:<declined@example.com>') socket.write('550 refused\r\n');
        else if (line.startsWith('MAIL FROM:') || line.startsWith('RCPT TO:')) socket.write('250 OK\r\n');
        else if (line === 'DATA') {
          inData = true;
          socket.write('354 send message\r\n');
        } else if (line === 'QUIT') {
          if (fault === 'disconnect-on-quit') return socket.end();
          if (fault === 'silent-on-quit') return stopReplying();
          return socket.end('221 bye\r\n');
        } else socket.write('500 unexpected command\r\n');
      }
    });
    socket.write('220 localhost\r\n');
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  onTestFinished(async () => {
    for (const socket of sockets) socket.destroy();
    await server[Symbol.asyncDispose]();
  });
  const address = server.address();
  if (!address || typeof address === 'string') throw new Error('Expected a TCP address');
  const service = new EmailService({
    approvalRecipient: 'approvals@example.com',
    from: 'actionproxy@example.com',
    outboxDir: os.tmpdir(),
    publicBaseUrl: 'https://actionproxy.example/console',
    smtp: { host: address.address, port: address.port },
    transport: 'smtp',
  });
  return { service, sessions, silent };
}

function toolCall(overrides: Partial<ToolCallRecord> = {}): ToolCallRecord {
  return {
    agentId: 'demo-agent',
    createdAt: now,
    decision: 'require_approval',
    id: 'toolcall_1',
    input: { apiToken: 'secret-token', to: 'customer@example.com' },
    metadata: {},
    reason: 'Send customer email',
    requestedBy: 'dev@example.com',
    risk: 'external_communication',
    status: 'pending_approval',
    toolName: 'gmail.send_email',
    updatedAt: now,
    ...overrides,
  };
}

function approval(overrides: Partial<ApprovalRecord> = {}): ApprovalRecord {
  return {
    createdAt: now,
    id: 'approval_1',
    originalInput: { apiToken: 'secret-token', to: 'customer@example.com' },
    requestedBy: 'dev@example.com',
    status: 'pending',
    toolCallId: 'toolcall_1',
    updatedAt: now,
    ...overrides,
  };
}
