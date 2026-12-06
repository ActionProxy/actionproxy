/** Explicitly invoked offline interoperability check; never fetches or prints tokens. */
import fs from 'node:fs';
import { AuthService } from '../../apps/server/src/security/auth-service';
import { loadPqcAuthConfig } from '../../apps/server/src/security/pqc-auth-config';
import { MemoryStore } from '../../apps/server/src/storage/memory-store';

async function main(): Promise<void> {
  const [apiTokenFile, mcpTokenFile] = process.argv.slice(2);
  if (!apiTokenFile || !mcpTokenFile) throw new Error('Usage: check-issuer.ts API_TOKEN_FILE MCP_TOKEN_FILE; configure pinned strict OIDC environment and ACTIONPROXY_MCP_RESOURCE_URL.');
  function readToken(filename: string): string {
    const stat = fs.statSync(filename);
    if (!stat.isFile() || stat.size > 12 * 1024 || (stat.mode & 0o077) !== 0) throw new Error('Token input must be a private bounded file.');
    return fs.readFileSync(filename, 'utf8').trim();
  }
  const policy = loadPqcAuthConfig();
  if (policy.profile !== 'pqc_required') throw new Error('Provider check requires the strict profile.');
  const auth = new AuthService({
    pqc: policy, mode: 'oidc_jwt', workspaceId: process.env.ACTIONPROXY_WORKSPACE_ID ?? 'default',
    allowedCorsOrigins: [], slackUserMap: {}, rateLimit: { max: 10, windowMs: 60000 },
    oidc: { issuer: process.env.ACTIONPROXY_OIDC_ISSUER, audience: process.env.ACTIONPROXY_OIDC_AUDIENCE,
      jwksPath: process.env.ACTIONPROXY_OIDC_JWKS_PATH, emailClaim: 'email', groupsClaim: 'groups', nameClaim: 'name', scopesClaim: 'scope' },
  }, new MemoryStore());
  auth.initialize();
  const results: Record<string, string> = {};
  for (const [name, filename] of [['oidc', apiTokenFile], ['mcp', mcpTokenFile]] as const) {
    try {
      const authorization = `Bearer ${readToken(filename)}`;
      if (name === 'oidc') await auth.authenticateAuthorizationHeader(authorization);
      else await auth.authenticateMcpAuthorizationHeader(authorization, process.env.ACTIONPROXY_MCP_RESOURCE_URL ?? '');
      results[name] = 'passed';
    } catch { results[name] = 'failed'; process.exitCode = 1; }
  }
  console.log(JSON.stringify({ version: 'actionproxy.pqc-issuer-check.v1', results, upstreamIdentityProvenance: 'not_assessed', transport: 'not_assessed', deploymentReadiness: 'incomplete' }, null, 2));
}

main().catch((error: unknown) => {
  console.error(error instanceof Error ? error.message : 'PQC reference command failed.');
  process.exitCode = 1;
});
