import { afterEach, describe, expect, it, vi } from 'vitest';
import { createHmac } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { MacKeyring, generateMacKeyringConfig, parseMacKeyringConfig, type MacKeyringConfig } from './mac-keyring';
import { signReceipt, verifyReceipt } from './action-receipts';
import { McpSessionAuthority, MCP_SESSION_KEYRING_VERSION } from './mcp-session';
import { SqliteStore } from '../storage/sqlite-store';
import type { ActionReceiptRecord } from '../models';

afterEach(() => vi.useRealTimers());

describe('purpose-separated MAC lifecycle', () => {
  it('uses distinct full tags and rejects cross-protocol/key-id substitution', () => {
    const config = generateMacKeyringConfig('active');
    const keyring = new MacKeyring(config);
    const receipt = keyring.sign('receipt', 'message');
    expect(receipt).toMatch(/^apxmac2\.active\.[a-f0-9]{64}$/u);
    expect(keyring.verify('receipt', 'message', receipt, 'active')).toBe(true);
    expect(keyring.verify('execution_grant', 'message', receipt)).toBe(false);
    expect(keyring.verify('mcp_session', 'message', receipt)).toBe(false);
    expect(keyring.verify('receipt', 'changed', receipt)).toBe(false);
    expect(keyring.verify('receipt', 'message', receipt, 'other')).toBe(false);
    expect(keyring.verify('receipt', 'message', receipt.replace('.active.', '.other.'))).toBe(false);
    expect(JSON.stringify(keyring.readiness())).not.toContain(config.keys[0]!.keyBase64url);
  });

  it('enforces absolute retirement across reconstructed authorities with no fallback', () => {
    const first = generateMacKeyringConfig('first');
    const next = generateMacKeyringConfig('next');
    const tag = new MacKeyring(first).sign('receipt', 'evidence');
    const until = new Date(Date.now() + 60_000).toISOString();
    const overlap = { ...next, keys: [...next.keys, { ...first.keys[0]!, verifyUntil: until }] };
    expect(new MacKeyring(overlap).verify('receipt', 'evidence', tag)).toBe(true);
    expect(new MacKeyring(overlap).sign('receipt', 'evidence')).toMatch(/^apxmac2\.next\./u);
    expect(new MacKeyring(overlap, () => Date.parse(until)).verify('receipt', 'evidence', tag)).toBe(false);
    expect(new MacKeyring(next).verify('receipt', 'evidence', tag)).toBe(false);
  });

  it('requires an explicit purpose-specific legacy deadline without reinterpreting old bytes', () => {
    const keys = generateMacKeyringConfig('new');
    const secret = 'historical-test-key';
    const signature = createHmac('sha256', secret).update('old bytes').digest('hex');
    const deadline = new Date(Date.now() + 60_000).toISOString();
    const configured: MacKeyringConfig = { ...keys, legacy: { receipt: { secret, verifyUntil: deadline } } };
    expect(new MacKeyring(keys).verifyLegacy('receipt', 'old bytes', signature)).toBe(false);
    expect(new MacKeyring(configured).verifyLegacy('receipt', 'old bytes', signature)).toBe(true);
    expect(new MacKeyring(configured).verifyLegacy('execution_grant', 'old bytes', signature)).toBe(false);
    expect(new MacKeyring(configured, () => Date.parse(deadline)).verifyLegacy('receipt', 'old bytes', signature)).toBe(false);
  });

  it('rejects invalid encoding, short/obvious-default keys, ambiguous IDs, and unbounded retirement', () => {
    const valid = generateMacKeyringConfig('active');
    expect(parseMacKeyringConfig(JSON.stringify(valid))).toEqual(valid);
    expect(parseMacKeyringConfig(undefined)).toBeUndefined();
    expect(() => parseMacKeyringConfig('{"activeKeyId":"first","activeKeyId":"second","keys":[]}')).toThrow('unique members');
    const invalid: unknown[] = [
      {}, { ...valid, activeKeyId: 'missing' },
      { ...valid, keys: [valid.keys[0], valid.keys[0]] },
      { ...valid, keys: [...valid.keys, { ...generateMacKeyringConfig('old').keys[0] }] },
      { ...valid, keys: [{ ...valid.keys[0], verifyUntil: '2030-01-01T00:00:00Z' }] },
      { ...valid, legacy: { receipt: { secret: 'local-dev-execution-grant-secret', verifyUntil: '2030-01-01T00:00:00Z' } } },
      ...['wrong padding=', Buffer.alloc(31, 1).toString('base64url'), Buffer.alloc(32).toString('base64url'), Buffer.from('local-dev-execution-grant-secret!').toString('base64url')]
        .map((keyBase64url) => ({ ...valid, keys: [{ id: 'active', keyBase64url }] })),
    ];
    for (const candidate of invalid) expect(() => parseMacKeyringConfig(JSON.stringify(candidate))).toThrow();
  });

  it('preserves legacy receipts, versions new receipts, and detects bound-content or key-ID tampering', () => {
    const secret = 'historical-receipt-test-key';
    const keys = generateMacKeyringConfig('new');
    const legacy = signReceipt(secret, unsignedReceipt());
    const current = signReceipt(keys, unsignedReceipt());
    expect(current.version).toBe('actionproxy.receipt.v2');
    expect(current.keyId).toBe('new');
    expect(verifyReceipt(keys, current)).toBe(true);
    expect(verifyReceipt(keys, { ...current, approvedInputHash: 'edited' })).toBe(false);
    expect(verifyReceipt(keys, { ...current, keyId: 'other' })).toBe(false);
    expect(verifyReceipt(secret, current)).toBe(false);
    expect(verifyReceipt(keys, legacy)).toBe(false);
    const bridge = { ...keys, legacy: { receipt: { secret, verifyUntil: new Date(Date.now() + 60_000).toISOString() } } };
    expect(verifyReceipt(bridge, legacy)).toBe(true);
    expect(verifyReceipt(secret, legacy)).toBe(true);
  });

  it('round-trips explicit v2 receipt envelopes through durable SQLite without rewriting v1', async () => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'actionproxy-mac-receipt-'));
    try {
      const keys = generateMacKeyringConfig('persisted');
      const file = path.join(directory, 'receipts.sqlite');
      const receipt = signReceipt(keys, unsignedReceipt());
      const store = new SqliteStore(file);
      await store.createActionReceipt(receipt);
      const reopened = new SqliteStore(file);
      const loaded = await reopened.getActionReceipt(receipt.id);
      expect(loaded).toEqual(receipt);
      expect(verifyReceipt(keys, loaded!)).toBe(true);
    } finally {
      fs.rmSync(directory, { recursive: true, force: true });
    }
  });

  it('rotates MCP sessions with explicit v2 migration and keeps expiry authoritative', () => {
    let now = Date.now();
    const first = generateMacKeyringConfig('first');
    const next = generateMacKeyringConfig('next');
    const secret = 'old-session-test-secret-at-least-32-bytes';
    const legacy = new McpSessionAuthority(secret, 30_000, { now: () => now }).issue(sessionBinding());
    const current = new McpSessionAuthority(first, 30_000, { now: () => now }).issue(sessionBinding());
    expect(current.session.version).toBe(MCP_SESSION_KEYRING_VERSION);
    const overlap: MacKeyringConfig = {
      ...next,
      keys: [...next.keys, { ...first.keys[0]!, verifyUntil: new Date(now + 60_000).toISOString() }],
      legacy: { mcp_session: { secret, verifyUntil: new Date(now + 10_000).toISOString() } },
    };
    const authority = new McpSessionAuthority(overlap, 30_000, { now: () => now });
    expect(authority.verify(current.token, sessionBinding()).keyId).toBe('first');
    expect(authority.verify(legacy.token, sessionBinding())).toEqual(legacy.session);
    expect(() => new McpSessionAuthority(next, 30_000).verify(current.token, sessionBinding())).toThrow();
    now += 10_000;
    expect(() => authority.verify(legacy.token, sessionBinding())).toThrow();
    now += 20_000;
    expect(() => authority.verify(current.token, sessionBinding())).toThrow('expired');
    expect(() => new McpSessionAuthority(first, 30_000, { now: () => now }).verify(current.token, sessionBinding())).toThrow('expired');
  });
});

function unsignedReceipt(): Omit<ActionReceiptRecord, 'receiptHash' | 'signature'> {
  const now = new Date().toISOString();
  return {
    approvedEnvelopeHash: 'envelope', approvedInputHash: 'input', createdAt: now,
    decisionActor: 'synthetic', decisionKind: 'policy_allow', executionMode: 'external_grant',
    id: 'receipt_synthetic', issuedAt: now, keyId: 'actionproxy-local-hmac-v1',
    operation: { name: 'docs.search' }, originalEnvelopeHash: 'envelope', originalInputHash: 'input',
    protocol: 'actionproxy_http', signatureAlg: 'HMAC-SHA256', source: { id: 'synthetic', type: 'http' },
    toolCallId: 'tool_synthetic', toolName: 'docs.search', version: 'actionproxy.receipt.v1', workspaceId: 'synthetic',
  };
}
function sessionBinding() {
  return { adapterId: 'client', catalogRevision: 'catalog', principalId: 'subject', protocolVersion: '2025-06-18', resource: 'https://local.example/mcp', tenantId: 'synthetic' };
}
