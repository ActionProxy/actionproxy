import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createHash, generateKeyPairSync, sign, type KeyObject } from 'node:crypto';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { buildApp } from '../app';
import { assertSafeStartupConfig, type AppConfig, type AuthConfig } from '../config';
import { MemoryStore } from '../storage/memory-store';
import { AuthService, type JwksFetch } from './auth-service';
import { importJwtVerificationKey, verifyJwtSignature } from './jwt-algorithms';
import * as algorithms from './jwt-algorithms';
import { generateMacKeyringConfig } from './mac-keyring';
import { loadPqcAuthConfig } from './pqc-auth-config';
import { ALL_SCOPES } from './scopes';
import vector from './fixtures/rfc9964-ml-dsa-65.json';

const ISSUER = 'https://synthetic-issuer.invalid';
const AUDIENCE = 'pqc-auth-test';
const RESOURCE = 'http://127.0.0.1:8787/mcp';
const pq = generateKeyPairSync('ml-dsa-65');
const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 });
const pqJwk = { ...pq.publicKey.export({ format: 'jwk' }), kid: 'pq-1', use: 'sig' };
const rsaJwk = { ...rsa.publicKey.export({ format: 'jwk' }), kid: 'rsa-1', alg: 'RS256', use: 'sig' };
const directories: string[] = [];
afterEach(() => { vi.restoreAllMocks(); vi.useRealTimers(); vi.unstubAllEnvs(); for (const directory of directories.splice(0)) fs.rmSync(directory, { recursive: true, force: true }); });
function base64(value: unknown) { return Buffer.from(JSON.stringify(value)).toString('base64url'); }
function token(claims: Record<string, unknown> = {}, header: Record<string, unknown> = {}, key: KeyObject = pq.privateKey) {
  const now = Math.floor(Date.now() / 1000);
  const input = `${base64({ alg: 'ML-DSA-65', kid: 'pq-1', typ: 'at+jwt', ...header })}.${base64({ iss: ISSUER, aud: AUDIENCE, sub: 'synthetic-agent', client_id: 'synthetic-client', iat: now, exp: now + 600,
    scope: ALL_SCOPES.join(' '), groups: ['actionproxy-admins', 'actionproxy-approvers'], ...claims })}`;
  return `${input}.${sign(key.asymmetricKeyType === 'rsa' ? 'RSA-SHA256' : null, Buffer.from(input), key).toString('base64url')}`;
}
function config(jwks = JSON.stringify({ keys: [pqJwk] })): AuthConfig {
  return { mode: 'oidc_jwt', workspaceId: 'pqc-test', allowedCorsOrigins: [], slackUserMap: {}, rateLimit: { max: 10000, windowMs: 60000 },
    oidc: { issuer: ISSUER, audience: AUDIENCE, jwksJson: jwks, emailClaim: 'email', groupsClaim: 'groups', nameClaim: 'name', scopesClaim: 'scope' },
    pqc: { profile: 'pqc_required', allowedAlgorithms: ['ML-DSA-65'], allowedClientIds: ['synthetic-client'], retiredKeyIds: [], maxTokenLifetimeSeconds: 900, clockSkewSeconds: 30, jwksSha384: createHash('sha384').update(jwks).digest('hex') } };
}
function service(auth = config(), fetch?: JwksFetch) { return new AuthService(auth, new MemoryStore(), fetch); }
function appConfig(auth = config()): AppConfig {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'actionproxy-pqc-auth-test-')); directories.push(directory);
  const policyPath = path.join(directory, 'policy.yaml');
  fs.writeFileSync(policyPath, 'version: 1\ndefault:\n  approval: required\n  reason: Synthetic approval\ntools: {}\n');
  return { host: '127.0.0.1', port: 0, dataDir: directory, policyPath, logLevel: 'silent', auth, deployment: { mode: 'self_hosted' }, localExecution: { mode: 'disabled' }, macKeys: generateMacKeyringConfig('test-mac'),
    mcp: { stdioDiscoveryEnabled: false, streamableHttp: { enabled: true, resourceUrl: RESOURCE, authorizationServer: ISSUER, allowedOrigins: [], sessionTtlMs: 60000, maxResponseBytes: 262144, requestTimeoutMs: 30000 } } };
}

describe('RFC 9964 independent ML-DSA-65 interoperability', () => {
  it('verifies Appendix A.1 Figure 4 via native AKP import and rejects tampering', () => {
    const key = importJwtVerificationKey(vector.jwk, 'ML-DSA-65');
    const input = Buffer.from(vector.signingInputHex, 'hex').toString('ascii');
    const signature = Buffer.from(vector.signatureHex, 'hex');
    expect(signature.length).toBe(3309); expect(verifyJwtSignature('ML-DSA-65', key, input, signature)).toBe(true);
    const altered = Buffer.from(signature); altered[32] = altered[32]! ^ 1;
    expect(verifyJwtSignature('ML-DSA-65', key, input, altered)).toBe(false);
    expect(verifyJwtSignature('ML-DSA-65', key, `${input}x`, signature)).toBe(false);
  });
});

describe('PQC authentication at HTTP authorization boundaries', () => {
  it('accepts OIDC and MCP, rejects RSA before submission, and disables alternate routes for valid PQC identities', async () => {
    const candidate = appConfig(); candidate.localExecution = { mode: 'mock' };
    fs.writeFileSync(candidate.policyPath, 'version: 1\ndefault:\n  approval: required\n  reason: Synthetic approval\ntools:\n  docs.search:\n    approval: never\n    reason: Synthetic read\n  dangerous.delete_customer:\n    approval: deny\n    reason: Destructive test is denied\n');
    const dispatches: string[] = [];
    const app = await buildApp(candidate, { registerTools: (tools) => {
      for (const name of ['docs.search', 'gmail.send_email', 'dangerous.delete_customer']) {
        tools.register(name, async () => { dispatches.push(name); return { ok: true, synthetic: true }; });
      }
    } });
    const headers = { authorization: `Bearer ${token()}` };
    const proposal = { agentId: 'synthetic-agent', toolName: 'reference.append', input: { text: 'synthetic' }, reason: 'test', metadata: { actionproxyExecution: 'external' } };
    try {
      const denied = await app.inject({ method: 'POST', url: '/v1/tool-calls', headers: { authorization: `Bearer ${token({}, { alg: 'RS256', kid: 'rsa-1' }, rsa.privateKey)}` }, payload: proposal });
      expect(denied.statusCode).toBe(401);
      expect((await app.inject({ method: 'GET', url: '/v1/tool-calls', headers })).json().toolCalls).toEqual([]);
      const approverHeaders = { authorization: `Bearer ${token({ sub: 'synthetic-approver' })}` };
      const approver = await app.inject({ method: 'POST', url: '/v1/approvers/users', headers: approverHeaders,
        payload: { displayName: 'Synthetic Approver', principalId: 'synthetic-approver', defaultApprover: true } });
      expect(approver.statusCode).toBe(201);
      const submission = await app.inject({ method: 'POST', url: '/v1/tool-calls', headers, payload: proposal });
      expect(submission.statusCode).toBe(200); expect(submission.json().status).toBe('pending_approval');
      const approvalId = submission.json().approval.id;
      const review = await app.inject({ method: 'GET', url: `/v1/approvals/${approvalId}/review`, headers: approverHeaders });
      expect(review.statusCode).toBe(200);
      const approvePayload = { inputDecision: { mode: 'original' }, reviewHash: review.json().reviewHash };
      const rejectedApproval = await app.inject({ method: 'POST', url: `/v1/approvals/${approvalId}/approve`,
        headers: { authorization: `Bearer ${token({ sub: 'synthetic-approver' }, { alg: 'RS256', kid: 'rsa-1' }, rsa.privateKey)}` }, payload: approvePayload });
      expect(rejectedApproval.statusCode).toBe(401);
      const approved = await app.inject({ method: 'POST', url: `/v1/approvals/${approvalId}/approve`, headers: approverHeaders, payload: approvePayload });
      expect(approved.statusCode).toBe(200); expect(approved.json().toolCall.result.grant.id).toBeTruthy();
      const mcp = await app.inject({ method: 'POST', url: '/mcp', headers: { authorization: `Bearer ${token({ aud: RESOURCE })}`, accept: 'application/json, text/event-stream' }, payload: { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'synthetic', version: '1' } } } });
      expect(mcp.statusCode).toBe(200); expect(mcp.headers['mcp-session-id']).toBeTruthy();
      const callMcp = (id: string, name: string, args: Record<string, unknown>, bearer = token({ aud: RESOURCE })) => app.inject({
        method: 'POST', url: '/mcp', headers: { authorization: `Bearer ${bearer}`, accept: 'application/json, text/event-stream',
          'mcp-protocol-version': '2025-06-18', 'mcp-session-id': String(mcp.headers['mcp-session-id']) },
        payload: { jsonrpc: '2.0', id, method: 'tools/call', params: { name, arguments: args } },
      });
      const missingScope = await callMcp('missing-scope', 'docs.search', { query: 'synthetic' }, token({ aud: RESOURCE, scope: 'tool_call:read' }));
      expect(missingScope.statusCode).toBe(403);
      expect(missingScope.json()).toMatchObject({ error: 'insufficient_scope', scope: 'tool_call:submit' });
      const classicalMcp = await callMcp('rsa-denied', 'docs.search', { query: 'synthetic' }, token({ aud: RESOURCE }, { alg: 'RS256', kid: 'rsa-1' }, rsa.privateKey));
      expect(classicalMcp.statusCode).toBe(401);
      expect(dispatches).toEqual([]);
      expect((await app.inject({ method: 'GET', url: '/v1/tool-calls', headers })).json().toolCalls).toHaveLength(1);
      const allowedMcp = await callMcp('allowed', 'docs.search', { query: 'synthetic' });
      expect(allowedMcp.statusCode).toBe(200);
      expect(allowedMcp.json().result.structuredContent.actionproxy).toMatchObject({ decision: 'allow', status: 'executed' });
      const replayMcp = await callMcp('allowed', 'docs.search', { query: 'synthetic' });
      expect(replayMcp.json().result.structuredContent.actionproxy.toolCallId).toBe(allowedMcp.json().result.structuredContent.actionproxy.toolCallId);
      expect(dispatches).toEqual(['docs.search']);
      const deniedMcp = await callMcp('policy-denied', 'dangerous.delete_customer', { customerId: 'synthetic', reason: 'test' });
      expect(deniedMcp.json().result.structuredContent.actionproxy).toMatchObject({ decision: 'deny', status: 'blocked' });
      const pendingMcp = await callMcp('approval-required', 'gmail.send_email', { to: 'synthetic@example.invalid', subject: 'synthetic', body: 'No real email' });
      expect(pendingMcp.json().result.structuredContent.actionproxy).toMatchObject({ decision: 'require_approval', status: 'pending_approval' });
      expect(dispatches).toEqual(['docs.search']);
      const mcpApprovalId = pendingMcp.json().result.structuredContent.actionproxy.approval.id;
      const mcpReview = await app.inject({ method: 'GET', url: `/v1/approvals/${mcpApprovalId}/review`, headers: approverHeaders });
      const mcpApproved = await app.inject({ method: 'POST', url: `/v1/approvals/${mcpApprovalId}/approve`, headers: approverHeaders,
        payload: { inputDecision: { mode: 'original' }, reviewHash: mcpReview.json().reviewHash } });
      expect(mcpApproved.statusCode).toBe(200); expect(mcpApproved.json().toolCall.status).toBe('executed');
      expect(dispatches).toEqual(['docs.search', 'gmail.send_email']);
      for (const url of ['/mcp', '/m%63p', '/%6dcp']) {
        const wrongResource = await app.inject({ method: 'POST', url, headers: { ...headers, accept: 'application/json, text/event-stream' }, payload: { jsonrpc: '2.0', id: 2, method: 'initialize', params: {} } });
        expect([401, 404]).toContain(wrongResource.statusCode);
      }
      for (const url of ['/v1/integrations', '/v1/service-accounts', '/v1/slack/interactions', '/v1/telegram/webhook', '/v1/approvers/users/test/telegram-connect', '/v1/approvers/users/test/telegram-connect/poll', '/v1/integrations/slack/oauth/callback']) {
        expect([403, 404]).toContain((await app.inject({ method: 'POST', url, headers, payload: {} })).statusCode);
      }
      const diagnostics = await app.inject({ method: 'GET', url: '/v1/security/pqc-readiness', headers });
      expect(diagnostics.statusCode).toBe(200); expect(diagnostics.json().deploymentReadiness).toBe('incomplete');
    } finally { await app.close(); }
  });
  it('rejects invalid identity/time/claims before action creation', async () => {
    const app = await buildApp(appConfig()); const now = Math.floor(Date.now() / 1000);
    try {
      for (const claims of [{ exp: now - 1 }, { nbf: now + 31 }, { iat: undefined }, { iat: now + 31 }, { exp: now + 901 }, { iss: 'https://untrusted.invalid' }, { aud: 'wrong' }, { client_id: 'wrong' }, { sub: undefined }, { workspace_id: 'wrong' }, { scope: '*' }]) {
        const response = await app.inject({ method: 'POST', url: '/v1/tool-calls', headers: { authorization: `Bearer ${token(claims)}` }, payload: { agentId: 'synthetic-agent', toolName: 'reference.append', input: {}, reason: 'must reject' } });
        expect(response.statusCode, JSON.stringify(claims)).toBe(401);
      }
      expect((await app.inject({ method: 'GET', url: '/v1/tool-calls', headers: { authorization: `Bearer ${token()}` } })).json().toolCalls).toEqual([]);
    } finally { await app.close(); }
  });
});

describe('PQC trust policy and input bounds', () => {
  it('accepts explicit issuer-bound migration RSA and ML-DSA and records legacy use', async () => {
    const auth = config(JSON.stringify({ keys: [pqJwk, rsaJwk] })); auth.pqc!.profile = 'migration'; auth.pqc!.allowedAlgorithms = ['RS256', 'ML-DSA-65'];
    const verifier = service(auth); verifier.initialize();
    await expect(verifier.authenticateAuthorizationHeader(`Bearer ${token()}`)).resolves.toMatchObject({ principalId: 'synthetic-agent' });
    await expect(verifier.authenticateAuthorizationHeader(`Bearer ${token({}, { alg: 'RS256', kid: 'rsa-1' }, rsa.privateKey)}`)).resolves.toMatchObject({ principalId: 'synthetic-agent' });
    expect(verifier.readiness().observed).toMatchObject({ acceptedRS256: 1, acceptedMlDsa65: 1 });
    await expect(verifier.authenticateAuthorizationHeader(`Bearer ${token({ iss: 'other' }, { alg: 'RS256', kid: 'rsa-1' }, rsa.privateKey)}`)).rejects.toThrow(/issuer/);
  });
  it.each([{ alg: 'none' }, { alg: 'PS256' }, { alg: 'ML-DSA-87' }, { crit: ['test'], test: true }, { b64: false }, { kid: undefined }])('rejects unsupported protected headers %j on both paths', async (header) => {
    const verifier = service();
    await expect(verifier.authenticateAuthorizationHeader(`Bearer ${token({}, header)}`)).rejects.toThrow();
    await expect(verifier.authenticateMcpAuthorizationHeader(`Bearer ${token({ aud: RESOURCE }, header)}`, RESOURCE)).rejects.toThrow();
  });
  it.each([{ ...pqJwk, pub: 'AA' }, { ...pqJwk, alg: 'ML-DSA-87' }, { ...pqJwk, kty: 'RSA' }, { ...pqJwk, priv: 'AA' }, { ...pqJwk, key_ops: ['verify', 'sign'] }, { ...pqJwk, use: 'enc' }])('fails startup for malformed or incompatible JWK %#', (jwk) => {
    expect(() => { const verifier = service(config(JSON.stringify({ keys: [jwk] }))); verifier.initialize(); }).toThrow();
  });
  it('rejects duplicate kid and duplicate JSON members including escaped names', async () => {
    expect(() => service(config(JSON.stringify({ keys: [pqJwk, pqJwk] })))).toThrow(/ambiguous/);
    const valid = token().split('.'); const header = Buffer.from('{"alg":"RS256","\\u0061lg":"ML-DSA-65","kid":"pq-1"}').toString('base64url');
    await expect(service().authenticateAuthorizationHeader(`Bearer ${header}.${valid[1]}.${valid[2]}`)).rejects.toThrow(/JSON/);
    expect(() => service(config('{"keys":[],"keys":[]}'))).toThrow(/invalid/);
  });
  it('rejects noncanonical, extra-segment, oversized, and modified tokens', async () => {
    const original = token(); const parts = original.split('.');
    const alteredClaims = JSON.parse(Buffer.from(parts[1]!, 'base64url').toString()); alteredClaims.sub = 'attacker';
    const alteredSignature = Buffer.from(parts[2]!, 'base64url'); alteredSignature[10] = alteredSignature[10]! ^ 1;
    for (const bad of [original + '.extra', original + '=', 'x'.repeat(13000), `${parts[0]}.${base64(alteredClaims)}.${parts[2]}`,
      `${parts[0]}.${parts[1]}.${alteredSignature.toString('base64url')}`, original + ' trailing']) {
      await expect(service().authenticateAuthorizationHeader(`Bearer ${bad}`)).rejects.toThrow();
    }
  });
  it('rejects static JWKS over byte/key limits without disabling bounds', () => {
    expect(() => service(config(' '.repeat(262145)))).toThrow();
    expect(() => service(config(JSON.stringify({ keys: Array.from({ length: 65 }, (_, index) => ({ ...pqJwk, kid: `key-${index}` })) })))).toThrow();
  });
  it('strict startup rejects remote trust, missing anchors/clients, bootstrap and local authentication', () => {
    for (const mutate of [
      (auth: AuthConfig) => { auth.oidc.jwksUri = 'https://issuer.invalid/jwks'; },
      (auth: AuthConfig) => { delete auth.pqc!.jwksSha384; },
      (auth: AuthConfig) => { auth.pqc!.allowedClientIds = []; },
      (auth: AuthConfig) => { auth.bootstrapAdminApiKey = 'synthetic-bootstrap'; },
      (auth: AuthConfig) => { auth.mode = 'none'; },
    ]) { const auth = config(); mutate(auth); expect(() => service(auth)).toThrow(); }
  });
  it('requires explicit policy and fails when runtime cannot verify native ML-DSA', () => {
    expect(loadPqcAuthConfig({}).profile).toBe('legacy');
    expect(() => loadPqcAuthConfig({ ACTIONPROXY_AUTH_PROFILE: 'migration' })).toThrow(/explicit/);
    expect(() => loadPqcAuthConfig({ ACTIONPROXY_AUTH_PROFILE: 'pqc_required', ACTIONPROXY_OIDC_ALLOWED_ALGORITHMS: 'RS256' })).toThrow();
    vi.spyOn(algorithms, 'pqcRuntimeCapability').mockReturnValue({ supported: false, node: 'unsupported', openssl: 'unsupported' });
    expect(() => service()).toThrow(/runtime\/provider/);
  });
  it('accepts the full signed-ledger retirement bound while keeping client identifiers bounded', () => {
    const retired = Array.from({ length: 128 }, (_, index) => `retired-${index}`);
    expect(loadPqcAuthConfig({ ACTIONPROXY_OIDC_RETIRED_KEY_IDS: retired.join(',') }).retiredKeyIds).toHaveLength(128);
    expect(() => loadPqcAuthConfig({ ACTIONPROXY_OIDC_RETIRED_KEY_IDS: [...retired, 'overflow'].join(',') })).toThrow();
    expect(() => loadPqcAuthConfig({ ACTIONPROXY_OIDC_ALLOWED_CLIENT_IDS: [...retired, 'overflow'].join(',') })).toThrow();
  });
  it('supports overlap and retirement after restart while pinning immutable strict trust', async () => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'actionproxy-pqc-trust-test-')); directories.push(directory);
    const next = generateKeyPairSync('ml-dsa-65'); const nextJwk = { ...next.publicKey.export({ format: 'jwk' }), kid: 'pq-2', use: 'sig' };
    const bundle = JSON.stringify({ keys: [pqJwk, nextJwk] }); const auth = config(bundle); const file = path.join(directory, 'jwks.json'); fs.writeFileSync(file, bundle);
    auth.oidc.jwksPath = file; delete auth.oidc.jwksJson; const first = service(auth); first.initialize();
    await expect(first.authenticateAuthorizationHeader(`Bearer ${token()}`)).resolves.toBeDefined();
    await expect(first.authenticateAuthorizationHeader(`Bearer ${token({}, { kid: 'pq-2' }, next.privateKey)}`)).resolves.toBeDefined();
    fs.writeFileSync(file, JSON.stringify({ keys: [rsaJwk] }));
    await expect(first.authenticateAuthorizationHeader(`Bearer ${token()}`)).resolves.toBeDefined(); expect(() => service(auth)).toThrow(/commitment/);
    fs.writeFileSync(file, bundle); auth.pqc!.retiredKeyIds = ['pq-1']; const restarted = service(auth); restarted.initialize();
    await expect(restarted.authenticateAuthorizationHeader(`Bearer ${token()}`)).rejects.toThrow(/retired/);
    await expect(restarted.authenticateAuthorizationHeader(`Bearer ${token({}, { kid: 'pq-2' }, next.privateKey)}`)).resolves.toBeDefined(); expect(restarted.readiness().observed.retiredKey).toBe(1);
  });
  it('bounds unknown-key refresh and repeated failed remote fetches', async () => {
    const auth = config(); auth.pqc!.profile = 'migration'; delete auth.oidc.jwksJson; auth.oidc.jwksUri = 'https://issuer.invalid/jwks';
    const fetch = vi.fn<JwksFetch>().mockImplementation(async () => new Response(JSON.stringify({ keys: [pqJwk] })) as unknown as Awaited<ReturnType<JwksFetch>>);
    const verifier = service(auth, fetch); await verifier.authenticateAuthorizationHeader(`Bearer ${token()}`);
    await Promise.all(Array.from({ length: 30 }, async (_, i) => expect(verifier.authenticateAuthorizationHeader(`Bearer ${token({}, { kid: `unknown-${i}` })}`)).rejects.toThrow())); expect(fetch).toHaveBeenCalledTimes(2);
    const unavailable = vi.fn<JwksFetch>().mockRejectedValue(new Error('provider secret must not escape')); const failed = service(auth, unavailable);
    for (let i = 0; i < 10; i++) await expect(failed.authenticateAuthorizationHeader(`Bearer ${token()}`)).rejects.toThrow('MCP JWKS is unavailable.'); expect(unavailable).toHaveBeenCalledTimes(1);
  });
  it('applies precise skew boundaries without expiry grace', async () => {
    vi.useFakeTimers(); vi.setSystemTime(new Date('2026-12-06T12:00:00Z')); const now = Math.floor(Date.now() / 1000); const verifier = service();
    await expect(verifier.authenticateAuthorizationHeader(`Bearer ${token({ iat: now + 30, nbf: now + 30, exp: now + 900 })}`)).resolves.toBeDefined();
    for (const claims of [{ iat: now + 31 }, { nbf: now + 31 }, { exp: now }, { iat: now - 301, exp: now + 600 }]) await expect(verifier.authenticateAuthorizationHeader(`Bearer ${token(claims)}`)).rejects.toThrow();
  });
  it('rejects absent/default/malformed/short production MAC material', () => {
    vi.stubEnv('NODE_ENV', 'production'); const candidate = appConfig(); delete candidate.macKeys;
    expect(() => assertSafeStartupConfig(candidate)).toThrow(/MAC/);
    for (const key of ['local-dev-execution-grant-secret', 'not base64', Buffer.alloc(16, 1).toString('base64url')]) {
      candidate.macKeys = { activeKeyId: 'bad', keys: [{ id: 'bad', keyBase64url: key }] }; expect(() => assertSafeStartupConfig(candidate)).toThrow();
    }
  });
});
