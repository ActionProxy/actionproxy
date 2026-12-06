import { createHash, createPrivateKey, createPublicKey, sign, verify, type KeyObject } from 'node:crypto';
import { z } from 'zod';
import { assertNoDuplicateJsonKeys, CANONICAL_JSON_VERSION, canonicalJsonStringify } from '../contracts/action-request';

export const AUDIT_CHECKPOINT_VERSION = 'actionproxy.audit-checkpoint.v1' as const;
export const AUDIT_ANCHOR_VERSION = 'actionproxy.audit-anchor.v1' as const;
export const AUDIT_CHECKPOINT_MAX_BYTES = 64 * 1024 * 1024;
const MAX_RECORDS = 100_000;
const SIGNATURE_BYTES = 3309;
const digestSchema = z.string().regex(/^[0-9a-f]{96}$/);
const identifierSchema = z.string().min(1).max(256);
const sequenceSchema = z.number().int().min(1).max(Number.MAX_SAFE_INTEGER);
const dateSchema = z.string().refine((value) => {
  const date = new Date(value);
  return Number.isFinite(date.getTime()) && date.toISOString() === value;
}, 'Expected canonical UTC ISO timestamp.');
const rangeSchema = z.object({
  firstSequence: sequenceSchema,
  lastSequence: sequenceSchema,
  recordCount: z.number().int().min(1).max(MAX_RECORDS),
  firstRecordId: identifierSchema,
  lastRecordId: identifierSchema,
  firstTimestamp: dateSchema,
  lastTimestamp: dateSchema,
}).strict();
const manifestSchema = z.object({
  version: z.literal(AUDIT_CHECKPOINT_VERSION),
  workspaceId: identifierSchema,
  createdAt: dateSchema,
  canonicalization: z.literal(CANONICAL_JSON_VERSION),
  contentDigestAlgorithm: z.literal('SHA-384'),
  contentDigest: digestSchema,
  // This is an outer commitment. It does not replace or reinterpret inner v1 hashes.
  historicalHashVersion: z.literal('actionproxy.audit-event.sha256.v1'),
  representation: z.enum(['stored-records', 'redacted-export']),
  range: rangeSchema,
  predecessorCheckpoint: digestSchema.nullable(),
  signer: z.object({ algorithm: z.literal('ML-DSA-65'), keyId: identifierSchema }).strict(),
}).strict();
const recordSchema = z.object({
  id: identifierSchema,
  workspaceId: identifierSchema,
  timestamp: dateSchema,
}).passthrough();
const checkpointSchema = z.object({
  manifest: manifestSchema,
  records: z.array(recordSchema).min(1).max(MAX_RECORDS),
  signature: z.string().regex(/^[A-Za-z0-9_-]+$/).length(4412),
}).strict();
const anchorSchema = z.object({
  version: z.literal(AUDIT_ANCHOR_VERSION),
  checkpointDigestAlgorithm: z.literal('SHA-384'),
  checkpointDigest: digestSchema,
  workspaceId: identifierSchema,
  range: rangeSchema,
  signerKeyId: identifierSchema,
}).strict();

export type AuditCheckpoint = z.infer<typeof checkpointSchema>;
export type AuditCheckpointManifest = AuditCheckpoint['manifest'];
export type AuditCheckpointAnchor = z.infer<typeof anchorSchema>;
export type AuditExportRecord = z.infer<typeof recordSchema>;

export interface SignAuditCheckpointOptions {
  records: AuditExportRecord[];
  workspaceId: string;
  keyId: string;
  privateKey: KeyObject;
  representation: AuditCheckpointManifest['representation'];
  createdAt?: string;
  /** The retained previous anchor, not an arbitrary database-supplied digest. */
  predecessor?: AuditCheckpointAnchor;
}

/** Import PEM through the maintained native provider; never accept another parameter set. */
export function importAuditSigningKey(pem: string | Buffer): KeyObject {
  const key = createPrivateKey(pem);
  assertMlDsa65(key, 'private');
  return key;
}

/** This public key must come from independent operator trust provisioning. */
export function importAuditTrustKey(pem: string | Buffer): KeyObject {
  if (Buffer.from(pem).toString('utf8').includes('PRIVATE KEY')) {
    throw new Error('Audit verification requires a public trust key, not private key material.');
  }
  const key = createPublicKey(pem);
  assertMlDsa65(key, 'public');
  return key;
}

export function signAuditCheckpoint(options: SignAuditCheckpointOptions): AuditCheckpoint {
  assertMlDsa65(options.privateKey, 'private');
  const predecessor = options.predecessor ? anchorSchema.parse(options.predecessor) : undefined;
  if (predecessor && predecessor.workspaceId !== options.workspaceId) {
    throw new Error('Predecessor anchor belongs to another workspace.');
  }
  const firstSequence = predecessor ? predecessor.range.lastSequence + 1 : 1;
  const records = z.array(recordSchema).min(1).max(MAX_RECORDS).parse(options.records);
  validateRecords(records, options.workspaceId);
  if (predecessor && records[0]!.timestamp <= predecessor.range.lastTimestamp) {
    throw new Error('Checkpoint records overlap or precede the retained predecessor range.');
  }
  const manifest = manifestSchema.parse({
    version: AUDIT_CHECKPOINT_VERSION,
    workspaceId: options.workspaceId,
    createdAt: options.createdAt ?? new Date().toISOString(),
    canonicalization: CANONICAL_JSON_VERSION,
    contentDigestAlgorithm: 'SHA-384',
    contentDigest: contentDigest(records),
    historicalHashVersion: 'actionproxy.audit-event.sha256.v1',
    representation: options.representation,
    range: {
      firstSequence,
      lastSequence: firstSequence + records.length - 1,
      recordCount: records.length,
      firstRecordId: records[0]!.id,
      lastRecordId: records[records.length - 1]!.id,
      firstTimestamp: records[0]!.timestamp,
      lastTimestamp: records[records.length - 1]!.timestamp,
    },
    predecessorCheckpoint: predecessor?.checkpointDigest ?? null,
    signer: { algorithm: 'ML-DSA-65', keyId: options.keyId },
  });
  const signature = sign(null, signingBytes(manifest), options.privateKey);
  if (signature.length !== SIGNATURE_BYTES) throw new Error('Unsupported ML-DSA-65 provider signature encoding.');
  const checkpoint = { manifest, records, signature: signature.toString('base64url') };
  boundedCanonical(checkpoint);
  return checkpoint;
}

/** A candidate anchor becomes evidence only after independently retained outside the mutable store. */
export function auditCheckpointAnchor(checkpoint: AuditCheckpoint): AuditCheckpointAnchor {
  const manifest = manifestSchema.parse(checkpoint.manifest);
  return {
    version: AUDIT_ANCHOR_VERSION,
    checkpointDigestAlgorithm: 'SHA-384',
    checkpointDigest: createHash('sha384').update(signingBytes(manifest)).digest('hex'),
    workspaceId: manifest.workspaceId,
    range: { ...manifest.range },
    signerKeyId: manifest.signer.keyId,
  };
}

export interface VerifyAuditCheckpointOptions {
  trustedKey: KeyObject;
  trustedKeyId: string;
  /** Must be independently retained, never accepted from the export itself. */
  expectedAnchor?: AuditCheckpointAnchor;
  /** Supply the prior retained anchor when verifying a continued range. */
  expectedPredecessor?: AuditCheckpointAnchor;
}

export function verifyAuditCheckpoint(
  value: unknown,
  options: VerifyAuditCheckpointOptions,
): {
  valid: true;
  recordCount: number;
  checkpointDigest: string;
  signerAuthenticity: 'verified';
  externalAnchoring: 'matched' | 'unverified';
  predecessorContinuity: 'genesis' | 'matched' | 'unverified';
  trustworthyTime: 'unverified';
  historicalInnerHashes: 'preserved-not-revalidated';
} {
  assertMlDsa65(options.trustedKey, 'public');
  boundedCanonical(value);
  const checkpoint = checkpointSchema.parse(value);
  const { manifest, records } = checkpoint;
  if (manifest.signer.keyId !== options.trustedKeyId) throw new Error('Checkpoint signer key id is not trusted.');
  const signature = Buffer.from(checkpoint.signature, 'base64url');
  if (signature.length !== SIGNATURE_BYTES || signature.toString('base64url') !== checkpoint.signature) {
    throw new Error('Invalid checkpoint signature encoding.');
  }
  if (!verify(null, signingBytes(manifest), options.trustedKey, signature)) {
    throw new Error('Checkpoint signature verification failed.');
  }
  validateRecords(records, manifest.workspaceId);
  if (
    manifest.range.recordCount !== records.length ||
    manifest.range.lastSequence - manifest.range.firstSequence + 1 !== records.length ||
    manifest.range.firstRecordId !== records[0]!.id ||
    manifest.range.lastRecordId !== records[records.length - 1]!.id ||
    manifest.range.firstTimestamp !== records[0]!.timestamp ||
    manifest.range.lastTimestamp !== records[records.length - 1]!.timestamp ||
    manifest.contentDigest !== contentDigest(records)
  ) throw new Error('Checkpoint content or range does not match the signed manifest.');
  if (manifest.predecessorCheckpoint === null && manifest.range.firstSequence !== 1) {
    throw new Error('A genesis checkpoint must start at sequence 1.');
  }
  const anchor = auditCheckpointAnchor(checkpoint);
  if (options.expectedAnchor) {
    const expected = anchorSchema.parse(options.expectedAnchor);
    if (canonicalJsonStringify(anchor) !== canonicalJsonStringify(expected)) {
      throw new Error('Checkpoint does not match the independently retained anchor.');
    }
  }
  if (options.expectedPredecessor) {
    const previous = anchorSchema.parse(options.expectedPredecessor);
    if (
      manifest.predecessorCheckpoint !== previous.checkpointDigest ||
      manifest.workspaceId !== previous.workspaceId ||
      manifest.range.firstSequence !== previous.range.lastSequence + 1 ||
      manifest.range.firstTimestamp <= previous.range.lastTimestamp
    ) throw new Error('Checkpoint does not continue the expected predecessor range.');
  }
  return {
    valid: true,
    recordCount: records.length,
    checkpointDigest: anchor.checkpointDigest,
    signerAuthenticity: 'verified',
    externalAnchoring: options.expectedAnchor ? 'matched' : 'unverified',
    predecessorContinuity: options.expectedPredecessor ? 'matched' : manifest.predecessorCheckpoint === null ? 'genesis' : 'unverified',
    trustworthyTime: 'unverified',
    historicalInnerHashes: 'preserved-not-revalidated',
  };
}

/** Bound bytes/depth before using the existing duplicate-key parser and canonicalization. */
export function parseAuditCheckpointJson(text: string): unknown {
  if (Buffer.byteLength(text, 'utf8') > AUDIT_CHECKPOINT_MAX_BYTES) throw new Error('Audit checkpoint input exceeds 64 MiB.');
  let depth = 0;
  let quoted = false;
  let escaped = false;
  for (const character of text) {
    if (quoted) {
      if (escaped) escaped = false;
      else if (character === '\\') escaped = true;
      else if (character === '"') quoted = false;
    } else if (character === '"') quoted = true;
    else if (character === '{' || character === '[') {
      if (++depth > 64) throw new Error('Audit checkpoint JSON exceeds depth 64.');
    } else if (character === '}' || character === ']') depth -= 1;
  }
  assertNoDuplicateJsonKeys(text);
  return JSON.parse(text) as unknown;
}

function assertMlDsa65(key: KeyObject, type: 'public' | 'private'): void {
  if (key.type !== type || key.asymmetricKeyType !== 'ml-dsa-65') {
    throw new Error(`Audit checkpoints require a native ML-DSA-65 ${type} key.`);
  }
}

function validateRecords(records: AuditExportRecord[], workspaceId: string): void {
  const ids = new Set<string>();
  let timestamp = '';
  for (const record of records) {
    if (record.workspaceId !== workspaceId) throw new Error('Audit record workspace does not match the checkpoint.');
    if (ids.has(record.id)) throw new Error('Duplicate audit record id.');
    if (timestamp && record.timestamp <= timestamp) throw new Error('Audit records must be in strictly increasing timestamp order.');
    ids.add(record.id);
    timestamp = record.timestamp;
  }
}

function contentDigest(records: AuditExportRecord[]): string {
  return createHash('sha384').update(boundedCanonical(records)).digest('hex');
}

function signingBytes(manifest: AuditCheckpointManifest): Buffer {
  return Buffer.from(`${AUDIT_CHECKPOINT_VERSION}\n${canonicalJsonStringify(manifest)}`, 'utf8');
}

function boundedCanonical(value: unknown): string {
  const serialized = canonicalJsonStringify(value);
  if (Buffer.byteLength(serialized, 'utf8') > AUDIT_CHECKPOINT_MAX_BYTES) throw new Error('Audit checkpoint exceeds 64 MiB.');
  return serialized;
}
