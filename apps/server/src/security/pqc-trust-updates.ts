import { createHash, sign, verify, type KeyObject } from 'node:crypto';
import { z } from 'zod';
import { canonicalJsonStringify } from '../contracts/action-request';
import type { JsonObject } from '../models';
import { canonicalBase64Url, importJwtVerificationKey } from './jwt-algorithms';
import { parseStrictJson } from './strict-json';

const MAX_BUNDLE_BYTES = 256 * 1024;
const identifier = z.string().min(1).max(256);
// Safe for the server's comma-separated retirement configuration without reinterpretation.
const keyIdentifier = identifier.regex(/^[A-Za-z0-9._:-]+$/);
const revision = z.number().int().min(0).max(Number.MAX_SAFE_INTEGER);
const issuer = z.string().url().max(2048);
const key = z.record(z.string(), z.unknown());
const bundleSchema = z.object({
  version: z.literal('actionproxy.oidc-trust.v1'),
  revision: revision.refine((value) => value > 0),
  issuer,
  audience: identifier,
  keys: z.array(key).min(1).max(32),
  retiredKeyIds: z.array(keyIdentifier).max(128),
}).strict();
const headerSchema = z.object({ alg: z.literal('ML-DSA-65'), kid: keyIdentifier, typ: z.literal('actionproxy-trust+jws') }).strict();
const stateSchema = z.object({
  version: z.literal('actionproxy.trust-ledger.v1'),
  revision,
  issuer,
  audience: identifier,
  administratorKeyId: keyIdentifier,
  administratorPublicKeySha384: z.string().regex(/^[a-f0-9]{96}$/),
  retiredKeyIds: z.array(keyIdentifier).max(128),
  bundleSha384: z.string().regex(/^[a-f0-9]{96}$/).nullable(),
}).strict();

export type PqcTrustBundle = z.infer<typeof bundleSchema>;
export type PqcTrustLedger = z.infer<typeof stateSchema>;

export function initializeTrustLedger(input: {
  issuer: string; audience: string; administratorKeyId: string; publicKey: KeyObject;
}): PqcTrustLedger {
  requireKey(input.publicKey, 'public');
  return stateSchema.parse({
    version: 'actionproxy.trust-ledger.v1', revision: 0,
    issuer: input.issuer, audience: input.audience, administratorKeyId: input.administratorKeyId,
    administratorPublicKeySha384: fingerprint(input.publicKey), retiredKeyIds: [], bundleSha384: null,
  });
}

/** Standards-based compact JWS, pure ML-DSA-65, empty context, RFC 9964. */
export function signTrustBundle(value: unknown, administratorKeyId: string, privateKey: KeyObject): string {
  requireKey(privateKey, 'private');
  const bundle = validateBundle(value);
  const header = headerSchema.parse({ alg: 'ML-DSA-65', kid: administratorKeyId, typ: 'actionproxy-trust+jws' });
  const encodedHeader = Buffer.from(canonicalJsonStringify(header)).toString('base64url');
  const payload = canonicalJsonStringify(bundle);
  if (Buffer.byteLength(payload) > MAX_BUNDLE_BYTES) throw new Error('Trust bundle exceeds 256 KiB.');
  const encodedPayload = Buffer.from(payload).toString('base64url');
  const signingInput = `${encodedHeader}.${encodedPayload}`;
  return `${signingInput}.${sign(null, Buffer.from(signingInput, 'ascii'), privateKey).toString('base64url')}`;
}

export function stageTrustBundle(compactJws: string, value: unknown, trustedPublicKey: KeyObject): {
  ledger: PqcTrustLedger;
  jwks: string;
  configuration: {
    revision: number; issuer: string; audience: string; jwksSha384: string; retiredKeyIds: string[];
    status: 'staged-not-applied';
  };
} {
  requireKey(trustedPublicKey, 'public');
  const ledger = stateSchema.parse(value);
  if (fingerprint(trustedPublicKey) !== ledger.administratorPublicKeySha384) throw new Error('Administrator trust key does not match retained ledger.');
  if (Buffer.byteLength(compactJws) > 360 * 1024) throw new Error('Signed trust update exceeds its size limit.');
  const pieces = compactJws.split('.');
  if (pieces.length !== 3 || pieces.some((piece) => !canonicalBase64Url(piece))) throw new Error('Malformed compact trust JWS.');
  const [protectedValue, payload, signature] = pieces as [string, string, string];
  const header = headerSchema.parse(parseStrictJson(Buffer.from(protectedValue, 'base64url'), 1024));
  if (header.kid !== ledger.administratorKeyId) throw new Error('Trust-update signer id does not match retained ledger.');
  const signatureBytes = Buffer.from(signature, 'base64url');
  if (signatureBytes.length !== 3309 || !verify(null, Buffer.from(`${protectedValue}.${payload}`, 'ascii'), trustedPublicKey, signatureBytes)) {
    throw new Error('Trust-update signature verification failed.');
  }
  const bundle = validateBundle(parseStrictJson(Buffer.from(payload, 'base64url'), MAX_BUNDLE_BYTES));
  if (bundle.issuer !== ledger.issuer || bundle.audience !== ledger.audience) throw new Error('Trust-update issuer/audience does not match retained policy.');
  if (bundle.revision <= ledger.revision) throw new Error('Trust-update revision is not strictly newer; rollback/replay rejected.');
  const retiredKeyIds = [...new Set([...ledger.retiredKeyIds, ...bundle.retiredKeyIds])].sort();
  if (retiredKeyIds.length > 128) throw new Error('Retirement ledger capacity exceeded; controlled ledger migration required.');
  const retired = new Set(retiredKeyIds);
  if (bundle.keys.some((candidate) => retired.has(candidate.kid as string))) throw new Error('Trust update attempts to restore a retired key id.');
  const jwks = `${canonicalJsonStringify({ keys: bundle.keys })}\n`;
  return {
    ledger: stateSchema.parse({ ...ledger, revision: bundle.revision, retiredKeyIds, bundleSha384: sha384(compactJws) }),
    jwks,
    configuration: {
      revision: bundle.revision, issuer: bundle.issuer, audience: bundle.audience,
      jwksSha384: sha384(jwks), retiredKeyIds, status: 'staged-not-applied',
    },
  };
}

function validateBundle(value: unknown): PqcTrustBundle {
  const bundle = bundleSchema.parse(value);
  const seen = new Set<string>();
  for (const candidate of bundle.keys) {
    const kid = keyIdentifier.parse(candidate.kid);
    if (seen.has(kid)) throw new Error('Duplicate key id in trust bundle.');
    seen.add(kid);
    // This strict trust workflow has one parameter set, never a token-negotiated algorithm.
    importJwtVerificationKey(candidate as JsonObject, 'ML-DSA-65');
  }
  if (new Set(bundle.retiredKeyIds).size !== bundle.retiredKeyIds.length) throw new Error('Duplicate retired key id.');
  return bundle;
}

function requireKey(keyObject: KeyObject, type: 'private' | 'public'): void {
  if (keyObject.type !== type || keyObject.asymmetricKeyType !== 'ml-dsa-65') throw new Error(`Trust updates require an ML-DSA-65 ${type} administrator key.`);
}
function fingerprint(keyObject: KeyObject): string {
  return sha384(keyObject.export({ type: 'spki', format: 'der' }));
}
function sha384(value: string | Buffer): string { return createHash('sha384').update(value).digest('hex'); }
