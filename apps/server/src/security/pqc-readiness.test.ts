import { createHash, generateKeyPairSync } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { withConfigDefaults, type ResolvedAppConfig } from '../config';
import type { AuditEvent } from '../models';
import { MemoryStore } from '../storage/memory-store';
import { AuthService } from './auth-service';
import { generateMacKeyringConfig } from './mac-keyring';
import { loadPqcAuthConfig } from './pqc-auth-config';
import { createPqcDiagnostics } from './pqc-readiness';

describe('secret-free PQC diagnostics', () => {
  it('commits a remote key source without exposing query credentials and binds MCP audience', async () => {
    const config = baseConfig();
    config.auth.oidc.jwksUri = 'https://issuer.invalid/jwks?access_key=synthetic-secret-do-not-log';
    config.mcp.streamableHttp.resourceUrl = 'https://gateway.invalid/mcp';
    config.mcp.streamableHttp.authorizationServer = 'https://issuer.invalid';
    const events: AuditEvent[] = [];
    const report = await createPqcDiagnostics(config, new AuthService(config.auth, new MemoryStore()), capture(events));
    expect(events[0]?.data).toMatchObject({ keySource: 'remote_jwks', remoteKeySourceSha384: expect.stringMatching(/^[a-f0-9]{96}$/u), mcpResourceAudience: 'https://gateway.invalid/mcp' });
    expect(JSON.stringify({ events, report: report() })).not.toContain('synthetic-secret-do-not-log');
    expect(JSON.stringify({ events, report: report() })).not.toContain(config.macKeys!.keys[0]!.keyBase64url);
    expect(report().deploymentReadiness).toBe('incomplete');
    expect(report().transport.keyEstablishment).toBe('unknown');
  });

  it('attests the strict verifier loaded pin even if its file changes before diagnostics', async () => {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'actionproxy-diagnostic-pin-'));
    try {
      const jwksPath = path.join(directory, 'public-jwks.json');
      const { publicKey } = generateKeyPairSync('ml-dsa-65');
      const raw = JSON.stringify({ keys: [{ ...publicKey.export({ format: 'jwk' }), kid: 'test-pq', use: 'sig' }] });
      fs.writeFileSync(jwksPath, raw);
      const pin = createHash('sha384').update(raw).digest('hex');
      const config = baseConfig();
      config.auth.pqc = loadPqcAuthConfig({ ACTIONPROXY_AUTH_PROFILE: 'pqc_required', ACTIONPROXY_OIDC_ALLOWED_CLIENT_IDS: 'test-client', ACTIONPROXY_OIDC_JWKS_SHA384: pin });
      config.auth.oidc.jwksPath = jwksPath;
      const auth = new AuthService(config.auth, new MemoryStore());
      auth.initialize();
      fs.writeFileSync(jwksPath, 'not the loaded trust bundle');
      const events: AuditEvent[] = [];
      await createPqcDiagnostics(config, auth, capture(events));
      expect(events[0]?.data.jwksSha384).toBe(pin);
    } finally { fs.rmSync(directory, { recursive: true, force: true }); }
  });
});

function capture(events: AuditEvent[]) {
  return { append: async (event: AuditEvent) => { events.push(event); }, list: async () => events };
}
function baseConfig(): ResolvedAppConfig {
  return withConfigDefaults({
    host: '127.0.0.1', port: 0, policyPath: 'unused', dataDir: 'unused', logLevel: 'silent',
    macKeys: generateMacKeyringConfig('diagnostic-test'),
    auth: { mode: 'oidc_jwt', allowedCorsOrigins: [], slackUserMap: {}, workspaceId: 'test', rateLimit: { max: 10, windowMs: 60_000 },
      pqc: loadPqcAuthConfig({}),
      oidc: { issuer: 'https://issuer.invalid', audience: 'gateway-test', nameClaim: 'name', scopesClaim: 'scope', emailClaim: 'email', groupsClaim: 'groups' },
    },
  });
}
