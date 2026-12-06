import fs from 'node:fs';
import { createHash, randomUUID } from 'node:crypto';
import type { AuthConfig, SlackUserMapping } from '../config';
import { ForbiddenError, UnauthorizedError } from '../errors';
import type { ApiKeyRecord, AuthContext, JsonObject, ServiceAccountRecord } from '../models';
import type { Store } from '../storage/store';
import { ALL_SCOPES } from './scopes';
import { randomToken, safeEqual, sha256Hex } from './crypto';
import { importJwtVerificationKey, pqcRuntimeCapability, verifyJwtSignature } from './jwt-algorithms';
import { loadPqcAuthConfig, validatePqcAuthConfig, type JwtAlgorithm, type PqcAuthConfig } from './pqc-auth-config';
import { parseStrictJson } from './strict-json';

export interface CreateServiceAccountInput {
  description?: string;
  groups?: string[];
  name: string;
  scopes?: string[];
}

export interface CreateApiKeyInput {
  scopes?: string[];
}

export interface CreatedApiKey {
  apiKey: ApiKeyRecord;
  token: string;
}

interface JwtHeader {
  alg?: string;
  kid?: string;
  typ?: string;
  crit?: unknown;
  b64?: unknown;
}

interface Jwks {
  keys?: JsonObject[];
}

interface JwksFetchResponse {
  body: {
    getReader(): {
      cancel(): Promise<unknown>;
      read(): Promise<{ done: boolean; value?: Uint8Array }>;
    };
  } | null;
  headers: {
    get(name: string): string | null;
  };
  ok: boolean;
}

export type JwksFetch = (
  url: string,
  init: { redirect: 'error'; signal: AbortSignal },
) => Promise<JwksFetchResponse>;

interface LoadedMcpJwks {
  fromCache: boolean;
  jwks: Jwks;
  remote: boolean;
}

const MCP_JWKS_CACHE_MS = 5 * 60 * 1000;
const MCP_JWKS_FETCH_TIMEOUT_MS = 3_000;
const MCP_JWKS_MAX_BYTES = 256 * 1024;
const MCP_JWKS_UNKNOWN_KID_REFRESH_COOLDOWN_MS = 30_000;
const MAX_JWT_BYTES = 12 * 1024;
const MAX_JWKS_KEYS = 64;

const defaultJwksFetch: JwksFetch = async (url, init) =>
  (await globalThis.fetch(url, init)) as unknown as JwksFetchResponse;

export class AuthService {
  private readonly allowedScopes: string[];
  private remoteJwksCache?: { fetchedAt: number; jwks: Jwks; uri: string };
  private remoteJwksFetch?: { promise: Promise<Jwks>; uri: string };
  private remoteUnknownKidRefreshedAt = 0;
  private remoteFailedAt?: number;
  private pinnedJwks?: Jwks;
  private readonly policy: PqcAuthConfig;
  private readonly runtime: ReturnType<typeof pqcRuntimeCapability>;
  private readonly observations = { acceptedRS256: 0, acceptedMlDsa65: 0, prohibitedAlgorithm: 0, retiredKey: 0, keyImportFailure: 0, invalidSignature: 0 };

  constructor(
    private readonly config: AuthConfig,
    private readonly store: Store,
    private readonly fetchJwks: JwksFetch = defaultJwksFetch,
    additionalScopes: readonly string[] = [],
  ) {
    this.allowedScopes = uniqueStrings([...ALL_SCOPES, ...additionalScopes]);
    this.policy = structuredClone(config.pqc ?? loadPqcAuthConfig({}));
    validatePqcAuthConfig(this.policy);
    this.runtime = this.policy.allowedAlgorithms.includes('ML-DSA-65')
      ? pqcRuntimeCapability() : { supported: false, node: process.versions.node, openssl: process.versions.openssl };
    if (this.policy.allowedAlgorithms.includes('ML-DSA-65') && !this.runtime.supported) {
      throw new Error('ML-DSA-65 authentication requires a supported Node runtime/provider with RFC 9964 AKP import.');
    }
    if (this.policy.profile !== 'legacy' && (!config.oidc.issuer || !config.oidc.audience)) {
      throw new Error('Migration and PQC authentication require a configured issuer and audience.');
    }
    if (this.policy.profile === 'pqc_required') {
      if (config.mode !== 'oidc_jwt' || config.bootstrapAdminApiKey || !this.policy.allowedClientIds.length ||
          !this.policy.jwksSha384 || config.oidc.jwksUri ||
          Number(Boolean(config.oidc.jwksPath)) + Number(Boolean(config.oidc.jwksJson)) !== 1) {
        throw new Error('PQC-required authentication requires OIDC, allowed clients, one independently pinned static JWKS, and no bootstrap key.');
      }
      this.pinnedJwks = this.readStaticJwks();
    }
  }

  /** Called before listening. No network trust bootstrap is permitted by the strict profile. */
  initialize(): void {
    if (this.policy.profile === 'legacy') return;
    if (this.config.oidc.jwksPath || this.config.oidc.jwksJson) {
      const jwks = this.pinnedJwks ?? this.readStaticJwks();
      let usable = 0;
      for (const jwk of jwks.keys ?? []) {
        if (this.policy.retiredKeyIds.includes(String(jwk.kid))) continue;
        const algorithm = jwk.alg as JwtAlgorithm;
        if (!this.policy.allowedAlgorithms.includes(algorithm)) {
          if (this.policy.profile === 'pqc_required') throw new Error('Strict JWKS contains a prohibited algorithm.');
          continue;
        }
        try { importJwtVerificationKey(jwk, algorithm); usable++; }
        catch { throw new Error('Configured JWKS signing key is invalid.'); }
      }
      if (!usable) throw new Error('Configured JWKS has no usable non-retired signing key.');
    }
  }

  readiness() {
    return {
      profile: this.policy.profile,
      allowedAlgorithms: [...this.policy.allowedAlgorithms],
      observed: { ...this.observations },
      runtime: { ...this.runtime, tested: this.policy.allowedAlgorithms.includes('ML-DSA-65') },
      keySource: this.pinnedJwks ? 'independently_pinned_static_jwks' : this.config.oidc.jwksUri ? 'remote_jwks' : 'static_jwks',
      retiredKeyCount: this.policy.retiredKeyIds.length,
      maxTokenLifetimeSeconds: this.policy.maxTokenLifetimeSeconds,
      clockSkewSeconds: this.policy.clockSkewSeconds,
    };
  }

  availableScopes(): string[] {
    return [...this.allowedScopes];
  }

  async ensureWorkspace(): Promise<void> {
    const existing = await this.store.getWorkspace(this.config.workspaceId);
    if (existing) return;

    await this.store.createWorkspace({
      createdAt: new Date().toISOString(),
      id: this.config.workspaceId,
      name: this.config.workspaceId,
    });
  }

  workspaceId(): string {
    return this.config.workspaceId;
  }

  localContext(actor = 'local-admin'): AuthContext {
    if (this.policy.profile === 'pqc_required') throw new UnauthorizedError('Local authentication is disabled by the PQC-required profile.');
    return {
      authProvider: 'none',
      displayName: actor,
      email: actor.includes('@') ? actor : undefined,
      groups: ['actionproxy-admins', 'actionproxy-approvers'],
      principalId: actor,
      principalType: 'local',
      scopes: ['*'],
      workspaceId: this.config.workspaceId,
    };
  }

  async authenticateAuthorizationHeader(value: string | undefined): Promise<AuthContext> {
    if (this.policy.profile === 'pqc_required') {
      const token = bearerToken(value);
      if (!token || token.startsWith('apx_') || this.isBootstrapToken(token)) throw new UnauthorizedError('PQC OIDC bearer authentication is required.');
      return this.authenticateOidcJwt(token);
    }
    if (this.config.mode === 'none') return this.localContext();

    const token = bearerToken(value);
    if (!token) throw new UnauthorizedError('Bearer authentication is required.');

    if (this.config.bootstrapAdminApiKey && safeEqual(token, this.config.bootstrapAdminApiKey)) {
      return {
        authProvider: 'api_key',
        displayName: 'Bootstrap Admin',
        groups: ['actionproxy-admins', 'actionproxy-approvers'],
        principalId: 'bootstrap-admin',
        principalType: 'service_account',
        scopes: ['*'],
        workspaceId: this.config.workspaceId,
      };
    }

    if (token.startsWith('apx_')) return this.authenticateApiKey(token);
    if (this.config.mode === 'oidc_jwt') return this.authenticateOidcJwt(token);

    throw new UnauthorizedError('API key authentication is required.');
  }

  /**
   * Strict OAuth access-token validation for the MCP protected-resource boundary.
   * This intentionally does not accept ActionProxy API keys, bootstrap keys, or
   * the implicit local context accepted by the generic API authentication path.
   */
  async authenticateMcpAuthorizationHeader(
    value: string | undefined,
    expectedAudience: string,
  ): Promise<AuthContext> {
    const token = bearerToken(value);
    if (!token || token.startsWith('apx_') || this.isBootstrapToken(token)) {
      throw new UnauthorizedError('MCP OAuth bearer authentication is required.');
    }

    const issuer = stringClaim(this.config.oidc.issuer);
    if (!issuer) throw new UnauthorizedError('MCP OAuth issuer is not configured.');
    if (!expectedAudience.trim()) throw new UnauthorizedError('MCP OAuth audience is not configured.');

    const { payload, algorithm } = await this.verifyToken(token, issuer, expectedAudience, true);

    const principalId = stringClaim(payload.sub);
    if (!principalId) throw new UnauthorizedError('MCP access token subject is missing.');
    const clientId = mcpClientId(payload);
    const scopes = strictScopesClaim(payload[this.config.oidc.scopesClaim]);
    if (scopes.includes('*')) throw new UnauthorizedError('MCP access token wildcard scope is not allowed.');

    this.assertClient(clientId);
    this.recordAcceptance(algorithm);
    const email = stringClaim(payload[this.config.oidc.emailClaim]);
    return {
      authProvider: 'oidc_jwt',
      clientId,
      displayName: stringClaim(payload[this.config.oidc.nameClaim]) ?? email ?? principalId,
      email,
      groups: stringArrayClaim(payload[this.config.oidc.groupsClaim]),
      principalId,
      principalType: 'user',
      scopes: restrictScopes(scopes, this.allowedScopes),
      workspaceId: this.config.workspaceId,
    };
  }

  async slackContext(mapping: SlackUserMapping | undefined, slackUserId: string): Promise<AuthContext> {
    if (this.policy.profile === 'pqc_required') throw new ForbiddenError('Slack authentication is disabled by the PQC-required profile.');
    if (this.config.mode === 'none') {
      return this.localContext(`slack:${slackUserId}`);
    }

    if (!mapping) {
      throw new ForbiddenError(`Slack user is not mapped to an ActionProxy principal: ${slackUserId}`);
    }

    return {
      authProvider: 'slack',
      displayName: mapping.displayName ?? mapping.email ?? mapping.principalId,
      email: mapping.email,
      groups: mapping.groups ?? [],
      principalId: mapping.principalId,
      principalType: 'slack',
      scopes: restrictScopes(
        mapping.scopes ?? ['approval:read', 'approval:approve', 'approval:reject'],
        this.allowedScopes,
      ),
      workspaceId: this.config.workspaceId,
    };
  }

  slackUserMapping(slackUserId: string): SlackUserMapping | undefined {
    return this.config.slackUserMap[slackUserId];
  }

  async telegramContext(telegramUserId: string): Promise<AuthContext> {
    if (this.policy.profile === 'pqc_required') throw new ForbiddenError('Telegram authentication is disabled by the PQC-required profile.');
    if (this.config.mode === 'none') {
      return this.localContext(`telegram:${telegramUserId}`);
    }

    throw new ForbiddenError(`Telegram user is not mapped to an ActionProxy principal: ${telegramUserId}`);
  }

  async createServiceAccount(input: CreateServiceAccountInput, actor: AuthContext): Promise<ServiceAccountRecord> {
    const now = new Date().toISOString();
    const scopes = uniqueStrings(input.scopes ?? ['tool_call:submit', 'tool_call:read']);
    this.assertSupportedScopes(scopes);
    const record: ServiceAccountRecord = {
      createdAt: now,
      description: input.description,
      groups: uniqueStrings(input.groups ?? []),
      id: `svc_${randomUUID()}`,
      name: input.name,
      scopes,
      updatedAt: now,
      workspaceId: actor.workspaceId,
    };
    return this.store.createServiceAccount(record);
  }

  async createApiKey(serviceAccountId: string, input: CreateApiKeyInput, actor: AuthContext): Promise<CreatedApiKey> {
    if (this.policy.profile === 'pqc_required') throw new ForbiddenError('API key issuance is disabled by the PQC-required profile.');
    const serviceAccount = await this.store.getServiceAccount(serviceAccountId);
    if (!serviceAccount || serviceAccount.workspaceId !== actor.workspaceId) {
      throw new ForbiddenError('Service account is not available in this workspace.');
    }
    if (serviceAccount.revokedAt) throw new ForbiddenError('Service account is revoked.');

    const keyPrefix = randomUUID().replaceAll('-', '').slice(0, 12);
    const token = `apx_${keyPrefix}_${randomToken(32)}`;
    const now = new Date().toISOString();
    const requestedScopes = input.scopes ?? serviceAccount.scopes;
    if (input.scopes) this.assertSupportedScopes(requestedScopes);
    const scopes = restrictScopes(
      restrictScopes(requestedScopes, serviceAccount.scopes),
      this.allowedScopes,
    );
    const record: ApiKeyRecord = {
      createdAt: now,
      id: `key_${randomUUID()}`,
      keyHash: hashApiKey(token),
      keyPrefix,
      scopes,
      serviceAccountId,
      workspaceId: actor.workspaceId,
    };
    await this.store.createApiKey(record);
    return { apiKey: record, token };
  }

  private async authenticateApiKey(token: string): Promise<AuthContext> {
    const keyPrefix = parseApiKeyPrefix(token);
    if (!keyPrefix) throw new UnauthorizedError('Invalid API key format.');

    const apiKey = await this.store.getApiKeyByPrefix(keyPrefix);
    if (!apiKey || apiKey.revokedAt || !safeEqual(apiKey.keyHash, hashApiKey(token))) {
      throw new UnauthorizedError('Invalid API key.');
    }

    const serviceAccount = await this.store.getServiceAccount(apiKey.serviceAccountId);
    if (!serviceAccount || serviceAccount.revokedAt) throw new UnauthorizedError('Service account is unavailable.');

    await this.store.updateApiKey({ ...apiKey, lastUsedAt: new Date().toISOString() });

    return {
      authProvider: 'api_key',
      displayName: serviceAccount.name,
      groups: serviceAccount.groups,
      principalId: serviceAccount.id,
      principalType: 'service_account',
      scopes: restrictScopes(
        restrictScopes(
          apiKey.scopes.length > 0 ? apiKey.scopes : serviceAccount.scopes,
          serviceAccount.scopes,
        ),
        this.allowedScopes,
      ),
      workspaceId: apiKey.workspaceId,
    };
  }

  private async authenticateOidcJwt(token: string): Promise<AuthContext> {
    const strict = this.policy.profile !== 'legacy';
    const { payload, algorithm } = await this.verifyToken(token, this.config.oidc.issuer, this.config.oidc.audience, false);
    const principalId = stringClaim(payload.sub) ?? (strict ? undefined : stringClaim(payload.email));
    if (!principalId) throw new UnauthorizedError('JWT subject is missing.');
    const clientId = strict ? mcpClientId(payload) : undefined;
    if (clientId) this.assertClient(clientId);
    const scopes = strictScopesClaim(payload[this.config.oidc.scopesClaim]);
    if (scopes.includes('*')) throw new UnauthorizedError('JWT wildcard scope is not allowed.');
    const email = stringClaim(payload[this.config.oidc.emailClaim]);
    this.recordAcceptance(algorithm);
    return {
      authProvider: 'oidc_jwt',
      ...(clientId ? { clientId } : {}),
      displayName: stringClaim(payload[this.config.oidc.nameClaim]) ?? email ?? principalId,
      email,
      groups: stringArrayClaim(payload[this.config.oidc.groupsClaim]),
      principalId,
      principalType: 'user',
      scopes: restrictScopes(scopes, this.allowedScopes),
      workspaceId: this.config.workspaceId,
    };
  }

  private assertClient(clientId: string): void {
    if (this.policy.allowedClientIds.length && !this.policy.allowedClientIds.includes(clientId)) {
      throw new UnauthorizedError('JWT client identity is not trusted.');
    }
  }

  private recordAcceptance(algorithm: JwtAlgorithm): void {
    if (algorithm === 'RS256') this.observations.acceptedRS256++;
    else this.observations.acceptedMlDsa65++;
  }

  private async verifyToken(token: string, issuer: string | undefined, audience: string | undefined, mcp: boolean): Promise<{ payload: JsonObject; algorithm: JwtAlgorithm }> {
    const { header, payload, signature, signedValue } = parseMcpJwt(token);
    if (!this.policy.allowedAlgorithms.includes(header.alg as JwtAlgorithm)) {
      this.observations.prohibitedAlgorithm++;
      throw new UnauthorizedError('JWT algorithm is not trusted.');
    }
    const algorithm = header.alg as JwtAlgorithm;
    const kid = stringClaim(header.kid);
    if (!kid || kid.length > 256) throw new UnauthorizedError('JWT key id is required.');
    if (this.policy.retiredKeyIds.includes(kid)) {
      this.observations.retiredKey++;
      throw new UnauthorizedError('JWT key id has been retired.');
    }
    // Prechecks cannot establish identity; they avoid remote fetch/crypto work for impossible contexts.
    if (issuer && payload.iss !== issuer) throw new UnauthorizedError('JWT issuer is not trusted.');
    if (audience && !strictAudienceMatches(payload.aud, audience)) throw new UnauthorizedError('JWT audience is not trusted.');
    let loaded = await this.loadMcpJwks();
    let jwk = resolveUniqueMcpSigningKey(loaded.jwks, kid);
    if (!jwk && loaded.remote && loaded.fromCache && this.canRefreshUnknownKid()) {
      loaded = await this.loadRemoteMcpJwks(true);
      jwk = resolveUniqueMcpSigningKey(loaded.jwks, kid);
    }
    if (!jwk) throw new UnauthorizedError('JWT key id is not trusted.');
    let key;
    try {
      if (this.policy.profile !== 'legacy' && jwk.alg !== algorithm) throw new Error('Missing or inconsistent trusted JWK algorithm.');
      key = importJwtVerificationKey(jwk, algorithm);
    }
    catch {
      this.observations.keyImportFailure++;
      throw new UnauthorizedError('JWKS signing key is not compatible.');
    }
    let verified = false;
    try { verified = verifyJwtSignature(algorithm, key, signedValue, signature); } catch { /* fail closed */ }
    if (!verified) {
      this.observations.invalidSignature++;
      throw new UnauthorizedError('JWT signature is invalid.');
    }
    const now = Math.floor(Date.now() / 1000);
    if (!isNumericDate(payload.exp) || payload.exp <= now) throw new UnauthorizedError('JWT expiry is missing or invalid.');
    if (payload.nbf !== undefined && (!isNumericDate(payload.nbf) || payload.nbf > now + this.policy.clockSkewSeconds)) {
      throw new UnauthorizedError(mcp ? 'JWT is not active.' : 'JWT is not active yet.');
    }
    if (this.policy.profile !== 'legacy') {
      if (!isNumericDate(payload.iat) || payload.iat > now + this.policy.clockSkewSeconds ||
          payload.iat > payload.exp || payload.exp - payload.iat > this.policy.maxTokenLifetimeSeconds ||
          payload.exp > now + this.policy.maxTokenLifetimeSeconds + this.policy.clockSkewSeconds) {
        throw new UnauthorizedError('JWT issuance time or lifetime is invalid.');
      }
      if (payload.workspace_id !== undefined && payload.workspace_id !== this.config.workspaceId) {
        throw new UnauthorizedError('JWT workspace is not trusted.');
      }
    }
    return { payload, algorithm };
  }

  private isBootstrapToken(token: string): boolean {
    return Boolean(this.config.bootstrapAdminApiKey && safeEqual(token, this.config.bootstrapAdminApiKey));
  }

  private assertSupportedScopes(scopes: string[]): void {
    const allowed = new Set(this.allowedScopes);
    const unsupported = scopes.find((scope) => !allowed.has(scope));
    if (unsupported) throw new ForbiddenError(`Unsupported scope for this edition: ${unsupported}`);
  }

  private readStaticJwks(): Jwks {
    let raw: string;
    try {
      if (this.config.oidc.jwksJson) raw = this.config.oidc.jwksJson;
      else {
        const file = this.config.oidc.jwksPath!;
        // Read a bounded amount even if a mounted file is replaced or grows during the read.
        const descriptor = fs.openSync(file, 'r');
        try {
          if (!fs.fstatSync(descriptor).isFile()) throw new Error('JWKS source is not a regular file');
          const buffer = Buffer.alloc(MCP_JWKS_MAX_BYTES + 1);
          let length = 0;
          while (length < buffer.length) {
            const read = fs.readSync(descriptor, buffer, length, buffer.length - length, null);
            if (read === 0) break;
            length += read;
          }
          if (length > MCP_JWKS_MAX_BYTES) throw new Error('oversize');
          raw = new TextDecoder('utf-8', { fatal: true }).decode(buffer.subarray(0, length));
        } finally { fs.closeSync(descriptor); }
      }
    } catch { throw new UnauthorizedError('MCP JWKS is unavailable.'); }
    if (this.policy.jwksSha384 && createHash('sha384').update(raw).digest('hex') !== this.policy.jwksSha384) {
      throw new Error('Static JWKS does not match its independently provisioned SHA-384 commitment.');
    }
    return parseMcpJwks(raw);
  }

  private async loadMcpJwks(): Promise<LoadedMcpJwks> {
    if (this.pinnedJwks) return { fromCache: true, jwks: this.pinnedJwks, remote: false };
    if (this.config.oidc.jwksJson || this.config.oidc.jwksPath) {
      return { fromCache: false, jwks: this.readStaticJwks(), remote: false };
    }
    if (this.config.oidc.jwksUri) return this.loadRemoteMcpJwks(false);
    throw new UnauthorizedError('MCP JWKS is not configured.');
  }

  private async loadRemoteMcpJwks(forceRefresh: boolean): Promise<LoadedMcpJwks> {
    const uri = safeRemoteJwksUri(this.config.oidc.jwksUri);
    const now = Date.now();
    if (
      !forceRefresh &&
      this.remoteJwksCache?.uri === uri &&
      now - this.remoteJwksCache.fetchedAt < MCP_JWKS_CACHE_MS
    ) {
      return { fromCache: true, jwks: this.remoteJwksCache.jwks, remote: true };
    }

    let pending = this.remoteJwksFetch?.uri === uri ? this.remoteJwksFetch.promise : undefined;
    if (!pending) {
      if (this.remoteFailedAt !== undefined && now - this.remoteFailedAt < MCP_JWKS_UNKNOWN_KID_REFRESH_COOLDOWN_MS) {
        throw new UnauthorizedError('MCP JWKS is unavailable.');
      }
      pending = this.fetchRemoteMcpJwks(uri);
      this.remoteJwksFetch = { promise: pending, uri };
    }

    try {
      const jwks = await pending;
      this.remoteFailedAt = undefined;
      this.remoteJwksCache = { fetchedAt: Date.now(), jwks, uri };
      return { fromCache: false, jwks, remote: true };
    } catch (error) {
      this.remoteFailedAt = Date.now();
      throw error;
    } finally {
      if (this.remoteJwksFetch?.promise === pending) this.remoteJwksFetch = undefined;
    }
  }

  private async fetchRemoteMcpJwks(uri: string): Promise<Jwks> {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), MCP_JWKS_FETCH_TIMEOUT_MS);
    try {
      const response = await this.fetchJwks(uri, { redirect: 'error', signal: controller.signal });
      if (!response.ok) throw new UnauthorizedError('MCP JWKS is unavailable.');
      const declaredLength = response.headers.get('content-length');
      if (declaredLength !== null) {
        const bytes = Number(declaredLength);
        if (!Number.isFinite(bytes) || bytes < 0 || bytes > MCP_JWKS_MAX_BYTES) {
          throw new UnauthorizedError('MCP JWKS response is too large.');
        }
      }
      return parseMcpJwks(await readBoundedResponse(response));
    } catch (error) {
      if (error instanceof UnauthorizedError) throw error;
      throw new UnauthorizedError('MCP JWKS is unavailable.');
    } finally {
      clearTimeout(timeout);
    }
  }

  private canRefreshUnknownKid(): boolean {
    const now = Date.now();
    if (now - this.remoteUnknownKidRefreshedAt < MCP_JWKS_UNKNOWN_KID_REFRESH_COOLDOWN_MS) return false;
    this.remoteUnknownKidRefreshedAt = now;
    return true;
  }
}

export function hashApiKey(token: string): string {
  return sha256Hex(token);
}

function bearerToken(value: string | undefined): string | undefined {
  if (!value || value.length > MAX_JWT_BYTES + 7) return undefined;
  return /^Bearer ([^\s]+)$/iu.exec(value)?.[1];
}

function parseApiKeyPrefix(token: string): string | undefined {
  const [, prefix] = token.match(/^apx_([^_]+)_/) ?? [];
  return prefix;
}

function parseMcpJwt(token: string): {
  header: JwtHeader;
  payload: JsonObject;
  signature: Buffer;
  signedValue: string;
} {
  if (Buffer.byteLength(token) > MAX_JWT_BYTES) throw new UnauthorizedError('JWT exceeds its size limit.');
  const segments = token.split('.');
  if (segments.length !== 3) throw new UnauthorizedError('MCP access token format is invalid.');
  const [encodedHeader, encodedPayload, encodedSignature] = segments;
  if (!encodedHeader || !encodedPayload || !encodedSignature) {
    throw new UnauthorizedError('MCP access token format is invalid.');
  }
  if (![encodedHeader, encodedPayload, encodedSignature].every(isUnpaddedBase64Url)) {
    throw new UnauthorizedError('MCP access token encoding is invalid.');
  }

  const header = parseMcpJsonSegment<JwtHeader>(encodedHeader);
  const payload = parseMcpJsonSegment<JsonObject>(encodedPayload);
  if (!isPlainObject(header) || !isPlainObject(payload)) {
    throw new UnauthorizedError('MCP access token claims are invalid.');
  }
  if (header.crit !== undefined || header.b64 !== undefined) {
    throw new UnauthorizedError('JWT critical headers or alternate payload encoding are not supported.');
  }

  const signature = Buffer.from(encodedSignature, 'base64url');
  if (signature.length === 0) throw new UnauthorizedError('MCP access token signature is invalid.');
  return {
    header,
    payload,
    signature,
    signedValue: `${encodedHeader}.${encodedPayload}`,
  };
}

function parseMcpJsonSegment<T>(value: string): T {
  try {
    return parseStrictJson(Buffer.from(value, 'base64url'), MAX_JWT_BYTES) as T;
  } catch {
    throw new UnauthorizedError('MCP access token contains invalid JSON.');
  }
}

function isUnpaddedBase64Url(value: string): boolean {
  if (!/^[A-Za-z0-9_-]+$/u.test(value)) return false;
  try {
    return Buffer.from(value, 'base64url').toString('base64url') === value;
  } catch {
    return false;
  }
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function parseMcpJwks(raw: string): Jwks {
  let parsed: unknown;
  try {
    parsed = parseStrictJson(raw, MCP_JWKS_MAX_BYTES);
  } catch {
    throw new UnauthorizedError('MCP JWKS is invalid.');
  }
  if (!isPlainObject(parsed) || !Array.isArray(parsed.keys) || parsed.keys.length === 0 || parsed.keys.length > MAX_JWKS_KEYS) {
    throw new UnauthorizedError('MCP JWKS is invalid.');
  }
  if (!parsed.keys.every(isPlainObject)) throw new UnauthorizedError('MCP JWKS is invalid.');
  const seen = new Set<string>();
  for (const key of parsed.keys) {
    if (typeof key.kid !== 'string' || !key.kid.length || key.kid.length > 256) throw new UnauthorizedError('MCP JWKS key id is invalid.');
    if (seen.has(key.kid)) throw new UnauthorizedError('MCP JWKS key id is ambiguous.');
    seen.add(key.kid);
    if (['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'priv', 'k'].some((name) => Object.hasOwn(key, name))) {
      throw new UnauthorizedError('MCP JWKS contains private key material.');
    }
  }
  return { keys: parsed.keys as JsonObject[] };
}

function resolveUniqueMcpSigningKey(jwks: Jwks, kid: string): JsonObject | undefined {
  const matching = (jwks.keys ?? []).filter((candidate) => candidate.kid === kid);
  if (matching.length > 1) throw new UnauthorizedError('MCP JWKS key id is ambiguous.');
  const [jwk] = matching;
  if (!jwk) return undefined;
  return jwk;
}

function strictAudienceMatches(value: unknown, expected: string): boolean {
  if (typeof value === 'string') return value === expected;
  return (
    Array.isArray(value) &&
    value.length > 0 &&
    value.every((audience): audience is string => typeof audience === 'string') &&
    value.includes(expected)
  );
}

function isNumericDate(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

function mcpClientId(payload: JsonObject): string {
  const clientClaimPresent = Object.prototype.hasOwnProperty.call(payload, 'client_id');
  const authorizedPartyPresent = Object.prototype.hasOwnProperty.call(payload, 'azp');
  const clientId = stringClaim(payload.client_id);
  const authorizedParty = stringClaim(payload.azp);
  if ((clientClaimPresent && !clientId) || (authorizedPartyPresent && !authorizedParty)) {
    throw new UnauthorizedError('MCP access token client identity is invalid.');
  }
  if (clientId && authorizedParty && clientId !== authorizedParty) {
    throw new UnauthorizedError('MCP access token client identity is inconsistent.');
  }
  const resolved = clientId ?? authorizedParty;
  if (!resolved) throw new UnauthorizedError('MCP access token client identity is missing.');
  return resolved;
}

function strictScopesClaim(value: unknown): string[] {
  if (value === undefined) return [];
  if (typeof value === 'string') return uniqueStrings(value.split(/\s+/u));
  if (Array.isArray(value) && value.every((scope): scope is string => typeof scope === 'string')) {
    return uniqueStrings(value);
  }
  throw new UnauthorizedError('MCP access token scope claim is invalid.');
}

function safeRemoteJwksUri(value: string | undefined): string {
  if (!value) throw new UnauthorizedError('MCP JWKS URI is not configured.');
  let uri: URL;
  try {
    uri = new URL(value);
  } catch {
    throw new UnauthorizedError('MCP JWKS URI is invalid.');
  }
  const loopback = uri.hostname === '127.0.0.1' || uri.hostname === '::1' || uri.hostname === 'localhost';
  if (uri.protocol !== 'https:' && !(uri.protocol === 'http:' && loopback)) {
    throw new UnauthorizedError('MCP JWKS URI must use HTTPS.');
  }
  if (uri.username || uri.password || uri.hash) throw new UnauthorizedError('MCP JWKS URI is invalid.');
  return uri.toString();
}

async function readBoundedResponse(response: JwksFetchResponse): Promise<string> {
  if (!response.body) throw new UnauthorizedError('MCP JWKS response is empty.');
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > MCP_JWKS_MAX_BYTES) {
        await reader.cancel();
        throw new UnauthorizedError('MCP JWKS response is too large.');
      }
      chunks.push(value);
    }
  } catch (error) {
    if (error instanceof UnauthorizedError) throw error;
    throw new UnauthorizedError('MCP JWKS is unavailable.');
  }
  return Buffer.concat(chunks.map((chunk) => Buffer.from(chunk))).toString('utf8');
}

function stringClaim(value: unknown): string | undefined {
  return typeof value === 'string' && value.trim().length > 0 ? value : undefined;
}

function stringArrayClaim(value: unknown): string[] {
  if (Array.isArray(value)) return uniqueStrings(value.filter((item): item is string => typeof item === 'string'));
  if (typeof value === 'string') return uniqueStrings(value.split(/[,\s]+/).filter(Boolean));
  return [];
}

function restrictScopes(requested: string[], allowed: string[]): string[] {
  const requestedUnique = uniqueStrings(requested);
  if (allowed.includes('*')) return requestedUnique;
  const allowedSet = new Set(allowed);
  return requestedUnique.filter((scope) => allowedSet.has(scope));
}

function uniqueStrings(values: string[]): string[] {
  return [...new Set(values.map((value) => value.trim()).filter(Boolean))];
}

export function allScopes(): string[] {
  return [...ALL_SCOPES];
}
