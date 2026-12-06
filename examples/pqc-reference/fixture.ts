/** TEST ONLY: synthetic identities, no OAuth authorization or production identity proof. */
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { AppConfig } from '../../apps/server/src/config';
import { generateMacKeyringConfig } from '../../apps/server/src/security/mac-keyring';
import { ALL_SCOPES } from '../../apps/server/src/security/scopes';

export function syntheticFixture(directory: string) {
  const keys = generateKeyPairSync('ml-dsa-65');
  const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const jwks = JSON.stringify({ keys: [{ ...keys.publicKey.export({ format: 'jwk' }), kid: 'synthetic-ml65', use: 'sig' }] });
  const issuer = 'https://synthetic-issuer.invalid';
  const audience = 'actionproxy-pqc-reference';
  const policyPath = path.join(directory, 'policy.yaml');
  fs.writeFileSync(policyPath, 'version: 1\ndefault:\n  approval: required\n  reason: Synthetic reference approval\ntools:\n  docs.search:\n    approval: never\n    reason: Synthetic read\n', { mode: 0o600 });
  const config: AppConfig = {
    host: '127.0.0.1', port: 0, dataDir: directory, policyPath, logLevel: 'silent',
    deployment: { mode: 'self_hosted' }, localExecution: { mode: 'disabled' },
    macKeys: generateMacKeyringConfig('synthetic-mac-1'),
    auth: {
      mode: 'oidc_jwt', workspaceId: 'pqc-reference', allowedCorsOrigins: [], slackUserMap: {},
      rateLimit: { max: 100000, windowMs: 60000 },
      oidc: { issuer, audience, jwksJson: jwks, emailClaim: 'email', groupsClaim: 'groups', nameClaim: 'name', scopesClaim: 'scope' },
      pqc: { profile: 'pqc_required', allowedAlgorithms: ['ML-DSA-65'], allowedClientIds: ['synthetic-client'], retiredKeyIds: [],
        maxTokenLifetimeSeconds: 900, clockSkewSeconds: 30, jwksSha384: createHash('sha384').update(jwks).digest('hex') },
    },
    mcp: { stdioDiscoveryEnabled: false, streamableHttp: { enabled: true, resourceUrl: 'http://127.0.0.1:8787/mcp',
      authorizationServer: issuer, allowedOrigins: [], sessionTtlMs: 60000, maxResponseBytes: 262144, requestTimeoutMs: 30000 } },
  };
  function token(subject = 'synthetic-agent', overrides: Record<string, unknown> = {}, classical = false) {
    const now = Math.floor(Date.now() / 1000);
    const header = { alg: classical ? 'RS256' : 'ML-DSA-65', kid: classical ? 'synthetic-rsa' : 'synthetic-ml65', typ: 'at+jwt' };
    const claims = { iss: issuer, aud: audience, sub: subject, client_id: 'synthetic-client', iat: now, exp: now + 600,
      scope: ALL_SCOPES.join(' '), groups: ['actionproxy-admins', 'actionproxy-approvers'], ...overrides };
    const input = [header, claims].map((value) => Buffer.from(JSON.stringify(value)).toString('base64url')).join('.');
    return `${input}.${sign(classical ? 'RSA-SHA256' : null, Buffer.from(input), classical ? rsa.privateKey : keys.privateKey).toString('base64url')}`;
  }
  return { config, token, keys, rsa, jwks };
}
