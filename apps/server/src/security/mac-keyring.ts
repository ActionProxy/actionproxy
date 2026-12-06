import { createHmac, hkdfSync, randomBytes, timingSafeEqual } from 'node:crypto';
import { parseStrictJson } from './strict-json';

export type MacPurpose = 'execution_grant' | 'execution_grant_id' | 'receipt' | 'mcp_session';
type LegacyPurpose = Exclude<MacPurpose, 'execution_grant_id'>;

export interface MacKeyringConfig {
  activeKeyId: string;
  keys: Array<{ id: string; keyBase64url: string; verifyUntil?: string }>;
  /** Explicit, verification-only bridge for pre-keyring bytes. Never used to issue new MACs. */
  legacy?: Partial<Record<LegacyPurpose, { secret: string; verifyUntil: string }>>;
}

const PREFIX = 'apxmac2';
const PURPOSES: LegacyPurpose[] = ['execution_grant', 'receipt', 'mcp_session'];
const ID = /^[A-Za-z0-9_-]{1,64}$/u;

export function parseMacKeyringConfig(raw: string | undefined): MacKeyringConfig | undefined {
  if (raw === undefined) return undefined;
  if (Buffer.byteLength(raw, 'utf8') > 32_768) throw new Error('MAC keyring configuration is too large.');
  let candidate: unknown;
  try { candidate = parseStrictJson(raw, 32_768); } catch { throw new Error('MAC keyring configuration must be bounded JSON with unique members.'); }
  return validateMacKeyringConfig(candidate);
}

export function generateMacKeyringConfig(keyId: string): MacKeyringConfig {
  return validateMacKeyringConfig({
    activeKeyId: keyId,
    keys: [{ id: keyId, keyBase64url: randomBytes(32).toString('base64url') }],
  });
}

/** Full 256-bit tags; HKDF-SHA256 (RFC 5869) gives every protocol its own key. */
export class MacKeyring {
  readonly activeKeyId: string;
  private readonly config: MacKeyringConfig;
  private readonly keys = new Map<string, { material: Buffer; verifyUntil?: number }>();

  constructor(config: MacKeyringConfig, private readonly now: () => number = Date.now) {
    this.config = validateMacKeyringConfig(config);
    this.activeKeyId = this.config.activeKeyId;
    for (const key of this.config.keys) {
      this.keys.set(key.id, {
        material: decodeKey(key.keyBase64url),
        verifyUntil: key.verifyUntil === undefined ? undefined : Date.parse(key.verifyUntil),
      });
    }
  }

  sign(purpose: MacPurpose, data: string): string {
    const key = this.keys.get(this.activeKeyId)!;
    return `${PREFIX}.${this.activeKeyId}.${this.tag(key.material, this.activeKeyId, purpose, data)}`;
  }

  verify(purpose: MacPurpose, data: string, signature: string, expectedKeyId?: string): boolean {
    const parsed = parseMacEnvelope(signature);
    if (!parsed || (expectedKeyId !== undefined && parsed.keyId !== expectedKeyId)) return false;
    const key = this.keys.get(parsed.keyId);
    if (!key || (key.verifyUntil !== undefined && this.now() >= key.verifyUntil)) return false;
    return equal(parsed.tag, this.tag(key.material, parsed.keyId, purpose, data));
  }

  verifyLegacy(purpose: LegacyPurpose, data: string, signature: string, encoding: 'hex' | 'base64url' = 'hex'): boolean {
    const legacy = this.config.legacy?.[purpose];
    if (!legacy || this.now() >= Date.parse(legacy.verifyUntil)) return false;
    return equal(signature, createHmac('sha256', legacy.secret).update(data).digest(encoding));
  }

  readiness(): {
    activeKeyId: string;
    algorithm: 'HMAC-SHA256';
    derivation: 'HKDF-SHA256';
    tagBits: 256;
    verificationKeys: Array<{ id: string; state: 'active' | 'verification_only' | 'retired'; verifyUntil?: string }>;
    legacyVerification: Array<{ purpose: LegacyPurpose; verifyUntil: string; retired: boolean }>;
  } {
    return {
      activeKeyId: this.activeKeyId,
      algorithm: 'HMAC-SHA256', derivation: 'HKDF-SHA256', tagBits: 256,
      verificationKeys: this.config.keys.map(({ id, verifyUntil }) => ({
        id, verifyUntil,
        state: id === this.activeKeyId ? 'active' : Date.parse(verifyUntil!) <= this.now() ? 'retired' : 'verification_only',
      })),
      legacyVerification: PURPOSES.flatMap((purpose) => {
        const legacy = this.config.legacy?.[purpose];
        return legacy ? [{ purpose, verifyUntil: legacy.verifyUntil, retired: Date.parse(legacy.verifyUntil) <= this.now() }] : [];
      }),
    };
  }

  private tag(master: Buffer, keyId: string, purpose: MacPurpose, data: string): string {
    const key = Buffer.from(hkdfSync('sha256', master, 'actionproxy.mac-keys.v2', `actionproxy/${purpose}/v2`, 32));
    return createHmac('sha256', key).update(`${PREFIX}.${keyId}.${purpose}.`).update(data).digest('hex');
  }
}

export function parseMacEnvelope(signature: string): { keyId: string; tag: string } | undefined {
  const match = /^apxmac2\.([A-Za-z0-9_-]{1,64})\.([a-f0-9]{64})$/u.exec(signature);
  return match ? { keyId: match[1]!, tag: match[2]! } : undefined;
}

export function receiptVersionFromSignature(signature: string): 'actionproxy.receipt.v1' | 'actionproxy.receipt.v2' {
  // Historical v1 is exactly a hex tag. The explicit v2 envelope is stored in
  // the existing opaque signature column; no historical record is rewritten.
  return signature.startsWith(`${PREFIX}.`) ? 'actionproxy.receipt.v2' : 'actionproxy.receipt.v1';
}

function validateMacKeyringConfig(candidate: unknown): MacKeyringConfig {
  if (!isRecord(candidate) || typeof candidate.activeKeyId !== 'string' || !ID.test(candidate.activeKeyId) ||
      !Array.isArray(candidate.keys) || candidate.keys.length < 1 || candidate.keys.length > 16) {
    throw new Error('MAC keyring needs a valid active key ID and one to sixteen keys.');
  }
  rejectUnknown(candidate, ['activeKeyId', 'keys', 'legacy']);
  const ids = new Set<string>();
  const material = new Set<string>();
  const keys: MacKeyringConfig['keys'] = candidate.keys.map((item: unknown) => {
    if (!isRecord(item) || typeof item.id !== 'string' || !ID.test(item.id) || typeof item.keyBase64url !== 'string') {
      throw new Error('MAC key entry is invalid.');
    }
    rejectUnknown(item, ['id', 'keyBase64url', 'verifyUntil']);
    decodeKey(item.keyBase64url);
    if (ids.has(item.id) || material.has(item.keyBase64url)) throw new Error('MAC keys must have distinct IDs and material.');
    ids.add(item.id); material.add(item.keyBase64url);
    if (item.id === candidate.activeKeyId) {
      if (item.verifyUntil !== undefined) throw new Error('Active MAC key cannot have a verification-only deadline.');
    } else if (!validDate(item.verifyUntil)) {
      throw new Error('Every non-active MAC key needs an absolute verification-only deadline.');
    }
    return { id: item.id, keyBase64url: item.keyBase64url, ...(item.verifyUntil === undefined ? {} : { verifyUntil: item.verifyUntil as string }) };
  });
  if (!ids.has(candidate.activeKeyId)) throw new Error('Active MAC key is not present.');
  let legacy: MacKeyringConfig['legacy'];
  if (candidate.legacy !== undefined) {
    if (!isRecord(candidate.legacy)) throw new Error('Legacy MAC migration configuration is invalid.');
    rejectUnknown(candidate.legacy, PURPOSES);
    legacy = {};
    for (const purpose of PURPOSES) {
      const entry = candidate.legacy[purpose];
      if (entry === undefined) continue;
      if (!isRecord(entry) || typeof entry.secret !== 'string' || entry.secret.length === 0 ||
          entry.secret.length > 4096 || !validDate(entry.verifyUntil)) throw new Error('Legacy MAC verification needs a key and absolute deadline.');
      rejectUnknown(entry, ['secret', 'verifyUntil']);
      if (entry.secret.includes('local-dev-') || entry.secret.startsWith('disabled-mcp-')) {
        throw new Error('Development MAC secrets cannot be imported into a keyring.');
      }
      legacy[purpose] = { secret: entry.secret, verifyUntil: entry.verifyUntil as string };
    }
  }
  return { activeKeyId: candidate.activeKeyId, keys, ...(legacy ? { legacy } : {}) };
}

function decodeKey(encoded: string): Buffer {
  if (!/^[A-Za-z0-9_-]+$/u.test(encoded) || encoded.length > 171) throw new Error('MAC key must be canonical base64url.');
  const key = Buffer.from(encoded, 'base64url');
  if (key.toString('base64url') !== encoded || key.length < 32 || key.length > 128) {
    throw new Error('MAC key must decode to 32 through 128 bytes.');
  }
  if (key.every((byte) => byte === key[0]) || key.toString('utf8').includes('local-dev-')) {
    throw new Error('Known default or repeated-byte MAC keys are not allowed.');
  }
  return key;
}

function validDate(value: unknown): value is string {
  return typeof value === 'string' && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/u.test(value) && Number.isFinite(Date.parse(value));
}
function equal(left: string, right: string): boolean {
  const a = Buffer.from(left); const b = Buffer.from(right);
  return a.length === b.length && timingSafeEqual(a, b);
}
function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}
function rejectUnknown(record: Record<string, unknown>, allowed: readonly string[]): void {
  if (Object.keys(record).some((key) => !allowed.includes(key))) throw new Error('MAC keyring contains an unsupported field.');
}
