import { createPublicKey, generateKeyPairSync, sign, verify, type KeyObject } from 'node:crypto';
import type { JsonObject } from '../models';
import type { JwtAlgorithm } from './pqc-auth-config';

const PRIVATE_MEMBERS = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'priv', 'k'];

/** Narrow RFC 7518 / RFC 9964 adapter; allowlisting and issuer trust live elsewhere. */
export function importJwtVerificationKey(jwk: JsonObject, algorithm: JwtAlgorithm): KeyObject {
  if (algorithm !== 'RS256' && algorithm !== 'ML-DSA-65') throw new Error('Unsupported JWT algorithm.');
  if (PRIVATE_MEMBERS.some((name) => Object.hasOwn(jwk, name))) throw new Error('Private material in public JWKS.');
  if (jwk.use !== undefined && jwk.use !== 'sig') throw new Error('Incompatible JWK use.');
  if (jwk.key_ops !== undefined && (!Array.isArray(jwk.key_ops) || jwk.key_ops.length !== 1 || jwk.key_ops[0] !== 'verify')) {
    throw new Error('Incompatible JWK operations.');
  }
  if (algorithm === 'ML-DSA-65') {
    if (jwk.kty !== 'AKP' || jwk.alg !== algorithm || !canonicalBase64Url(jwk.pub) ||
        Buffer.from(jwk.pub, 'base64url').length !== 1952) throw new Error('Incompatible ML-DSA-65 JWK.');
  } else {
    if (jwk.kty !== 'RSA' || (jwk.alg !== undefined && jwk.alg !== algorithm) ||
        !canonicalBase64Url(jwk.n) || !canonicalBase64Url(jwk.e)) throw new Error('Incompatible RS256 JWK.');
  }
  // Native import understands the standardized AKP/pub/alg format; no custom ASN.1 conversion.
  const key = createPublicKey({ format: 'jwk', key: jwk });
  if (key.asymmetricKeyType !== (algorithm === 'ML-DSA-65' ? 'ml-dsa-65' : 'rsa')) throw new Error('JWK parameter set mismatch.');
  if (algorithm === 'RS256' && (key.asymmetricKeyDetails?.modulusLength ?? 0) < 2048) throw new Error('RSA key is too small.');
  return key;
}

export function verifyJwtSignature(algorithm: JwtAlgorithm, key: KeyObject, signingInput: string, signature: Buffer): boolean {
  if (algorithm !== 'RS256' && algorithm !== 'ML-DSA-65') return false;
  if (key.asymmetricKeyType !== (algorithm === 'ML-DSA-65' ? 'ml-dsa-65' : 'rsa')) return false;
  if (algorithm === 'ML-DSA-65' && signature.length !== 3309) return false;
  return verify(algorithm === 'ML-DSA-65' ? null : 'RSA-SHA256', Buffer.from(signingInput, 'ascii'), key, signature);
}

export function canonicalBase64Url(value: unknown): value is string {
  return typeof value === 'string' && /^[A-Za-z0-9_-]+$/u.test(value) && Buffer.from(value, 'base64url').toString('base64url') === value;
}

export function pqcRuntimeCapability(): { supported: boolean; node: string; openssl: string } {
  let supported = false;
  try {
    // This probes the complete required path, not merely the availability of an algorithm name.
    const { publicKey, privateKey } = generateKeyPairSync('ml-dsa-65');
    const jwk = publicKey.export({ format: 'jwk' }) as JsonObject;
    const imported = importJwtVerificationKey(jwk, 'ML-DSA-65');
    const payload = Buffer.from('ActionProxy ML-DSA-65 runtime capability probe');
    supported = verify(null, payload, imported, sign(null, payload, privateKey));
  } catch { /* Unsupported runtime/provider must never trigger algorithm fallback. */ }
  return { supported, node: process.versions.node, openssl: process.versions.openssl };
}
