import { generateKeyPairSync, type KeyObject } from 'node:crypto';
import { beforeAll, describe, expect, it } from 'vitest';
import {
  auditCheckpointAnchor,
  importAuditTrustKey,
  parseAuditCheckpointJson,
  signAuditCheckpoint,
  verifyAuditCheckpoint,
  type AuditExportRecord,
} from './audit-checkpoints';

let privateKey: KeyObject;
let publicKey: KeyObject;
beforeAll(() => { ({ privateKey, publicKey } = generateKeyPairSync('ml-dsa-65')); });

const records: AuditExportRecord[] = [1, 2, 3].map((index) => ({
  id: `event-${index}`,
  workspaceId: 'workspace-1',
  timestamp: `2026-12-06T00:00:0${index}.000Z`,
  eventHash: `${index}`.repeat(64),
  previousEventHash: index > 1 ? `${index - 1}`.repeat(64) : null,
  data: { sensitiveValue: '[REDACTED]', ordinal: index },
}));
const checkpoint = () => signAuditCheckpoint({
  records,
  workspaceId: 'workspace-1',
  privateKey,
  keyId: 'audit-key-1',
  representation: 'redacted-export',
  createdAt: '2026-12-06T00:01:00.000Z',
});

describe('ML-DSA-65 audit checkpoint boundary', () => {
  it('preserves historical records and verifies with an independently supplied trust key and anchor', () => {
    const original = JSON.stringify(records);
    const signed = checkpoint();
    const anchor = auditCheckpointAnchor(signed);
    expect(verifyAuditCheckpoint(signed, { trustedKey: publicKey, trustedKeyId: 'audit-key-1', expectedAnchor: anchor }))
      .toMatchObject({ valid: true, recordCount: 3, externalAnchoring: 'matched', trustworthyTime: 'unverified', historicalInnerHashes: 'preserved-not-revalidated' });
    expect(JSON.stringify(records)).toBe(original);
    expect(signed.records).toEqual(records);
  });

  it('does not mistake signer authenticity for anchoring or trustworthy time', () => {
    expect(verifyAuditCheckpoint(checkpoint(), { trustedKey: publicKey, trustedKeyId: 'audit-key-1' }))
      .toMatchObject({ signerAuthenticity: 'verified', externalAnchoring: 'unverified', trustworthyTime: 'unverified' });
  });

  it('rejects the wrong independently provisioned key even when the key id agrees', () => {
    const wrong = generateKeyPairSync('ml-dsa-65').publicKey;
    expect(() => verifyAuditCheckpoint(checkpoint(), { trustedKey: wrong, trustedKeyId: 'audit-key-1' })).toThrow('signature verification');
    expect(() => verifyAuditCheckpoint(checkpoint(), { trustedKey: publicKey, trustedKeyId: 'other' })).toThrow('key id');
  });

  it.each(['modified', 'reordered', 'missing', 'duplicated'] as const)('rejects %s records within the signed range', (mutation) => {
    const signed = checkpoint();
    const anchor = auditCheckpointAnchor(signed);
    const edited = structuredClone(signed);
    if (mutation === 'modified') edited.records[1]!.data = { ordinal: 999 };
    if (mutation === 'reordered') edited.records.reverse();
    if (mutation === 'missing') edited.records.pop();
    if (mutation === 'duplicated') edited.records[1] = edited.records[0]!;
    expect(() => verifyAuditCheckpoint(edited, { trustedKey: publicKey, trustedKeyId: 'audit-key-1', expectedAnchor: anchor })).toThrow();
  });

  it.each(['workspaceId', 'createdAt', 'contentDigest', 'predecessorCheckpoint', 'representation'] as const)('binds manifest field %s', (field) => {
    const signed = checkpoint();
    const edited = structuredClone(signed);
    const values = { workspaceId: 'other', createdAt: '2026-12-07T00:00:00.000Z', contentDigest: 'f'.repeat(96), predecessorCheckpoint: 'f'.repeat(96), representation: 'stored-records' };
    Object.assign(edited.manifest, { [field]: values[field] });
    expect(() => verifyAuditCheckpoint(edited, { trustedKey: publicKey, trustedKeyId: 'audit-key-1' })).toThrow();
  });

  it('rejects a valid older range when the verifier retained a later checkpoint', () => {
    const first = checkpoint();
    const next = signAuditCheckpoint({
      records: [{ ...records[2]!, id: 'event-4', timestamp: '2026-12-06T00:00:04.000Z' }],
      workspaceId: 'workspace-1', privateKey, keyId: 'audit-key-1', representation: 'redacted-export',
      predecessor: auditCheckpointAnchor(first),
    });
    expect(next.manifest.range).toMatchObject({ firstSequence: 4, lastSequence: 4, recordCount: 1 });
    expect(verifyAuditCheckpoint(next, { trustedKey: publicKey, trustedKeyId: 'audit-key-1', expectedAnchor: auditCheckpointAnchor(next), expectedPredecessor: auditCheckpointAnchor(first) }))
      .toMatchObject({ predecessorContinuity: 'matched' });
    expect(() => verifyAuditCheckpoint(first, { trustedKey: publicKey, trustedKeyId: 'audit-key-1', expectedAnchor: auditCheckpointAnchor(next) })).toThrow('retained anchor');
    // Without a later anchor, a valid old checkpoint remains valid: no unsupported tail claim.
    expect(verifyAuditCheckpoint(first, { trustedKey: publicKey, trustedKeyId: 'audit-key-1' }).valid).toBe(true);
  });

  it('requires correct predecessor workspace, digest and sequence continuity', () => {
    const first = checkpoint();
    const anchor = auditCheckpointAnchor(first);
    expect(() => signAuditCheckpoint({ records, workspaceId: 'workspace-2', privateKey, keyId: 'audit-key-1', representation: 'stored-records', predecessor: anchor })).toThrow('another workspace');
    expect(() => signAuditCheckpoint({ records, workspaceId: 'workspace-1', privateKey, keyId: 'audit-key-1', representation: 'redacted-export', predecessor: anchor })).toThrow('overlap');
    const nextRecords = [{ ...records[2]!, id: 'event-4', timestamp: '2026-12-06T00:00:04.000Z' }];
    const next = signAuditCheckpoint({ records: nextRecords, workspaceId: 'workspace-1', privateKey, keyId: 'audit-key-1', representation: 'redacted-export', predecessor: anchor });
    expect(() => verifyAuditCheckpoint(next, { trustedKey: publicKey, trustedKeyId: 'audit-key-1', expectedPredecessor: { ...anchor, checkpointDigest: 'e'.repeat(96) } })).toThrow('predecessor');
    expect(verifyAuditCheckpoint(next, { trustedKey: publicKey, trustedKeyId: 'audit-key-1' }).predecessorContinuity).toBe('unverified');
  });

  it('rejects malformed signatures, embedded trust material and private keys for verification', () => {
    const signed = checkpoint();
    expect(() => verifyAuditCheckpoint({ ...signed, signature: `${signed.signature.slice(0, -1)}=` }, { trustedKey: publicKey, trustedKeyId: 'audit-key-1' })).toThrow();
    expect(() => verifyAuditCheckpoint({ ...signed, publicKey: publicKey.export({ format: 'pem', type: 'spki' }) }, { trustedKey: publicKey, trustedKeyId: 'audit-key-1' })).toThrow();
    expect(() => importAuditTrustKey(privateKey.export({ format: 'pem', type: 'pkcs8' }))).toThrow('private key material');
    const classical = generateKeyPairSync('ed25519');
    expect(() => importAuditTrustKey(classical.publicKey.export({ format: 'pem', type: 'spki' }))).toThrow('ML-DSA-65');
  });

  it('rejects duplicate keys, nested parser bombs and trailing JSON', () => {
    expect(() => parseAuditCheckpointJson('{"records":[],"records":[]}')).toThrow('Duplicate');
    expect(() => parseAuditCheckpointJson(`${'['.repeat(65)}0${']'.repeat(65)}`)).toThrow('depth');
    expect(() => parseAuditCheckpointJson('{} {}')).toThrow();
    expect(parseAuditCheckpointJson('{"escaped":"\\\"["}')).toEqual({ escaped: '"[' });
  });

  it('refuses mixed workspaces, invalid ranges, unordered events and unsafe sequence numbers', () => {
    const base = { records, workspaceId: 'workspace-1', privateKey, keyId: 'audit-key-1', representation: 'stored-records' as const };
    expect(() => signAuditCheckpoint({ ...base, records: [...records].reverse() })).toThrow('timestamp order');
    expect(() => signAuditCheckpoint({ ...base, records: [{ ...records[0]!, workspaceId: 'other' }] })).toThrow('workspace');
    const anchor = auditCheckpointAnchor(checkpoint());
    expect(() => signAuditCheckpoint({ ...base, predecessor: { ...anchor, range: { ...anchor.range, lastSequence: Number.MAX_SAFE_INTEGER } } })).toThrow();
  });
});
