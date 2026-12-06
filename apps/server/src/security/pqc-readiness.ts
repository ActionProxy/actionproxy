import { createHash, randomUUID } from 'node:crypto';
import fs from 'node:fs';
import type { ResolvedAppConfig } from '../config';
import type { AuditStore } from '../storage/audit-store';
import type { AuthService } from './auth-service';
import { MacKeyring } from './mac-keyring';

/** No request header or operator checkbox is accepted as transport/issuer evidence. */
export async function createPqcDiagnostics(
  config: ResolvedAppConfig, auth: AuthService, audit: AuditStore,
) {
  const mac = config.macKeys ? new MacKeyring(config.macKeys) : undefined;
  const policy = config.auth.pqc;
  // Configuration is privileged process input. Record its public trust commitment
  // at every restart; never include MAC material, raw credentials, or claims.
  if (policy) {
    // Strict AuthService already checked and retained exactly this commitment.
    // Re-reading its mutable source here could attest bytes it never loaded.
    const jwksSha384 = policy.profile === 'pqc_required' ? policy.jwksSha384 : staticJwksCommitment(config);
    const remoteSource = config.auth.oidc.jwksUri;
    const trust = {
      profile: policy.profile, algorithms: policy.allowedAlgorithms,
      issuer: config.auth.oidc.issuer ?? null, audience: config.auth.oidc.audience ?? null,
      clients: policy.allowedClientIds, retiredKeyIds: policy.retiredKeyIds,
      maxLifetime: policy.maxTokenLifetimeSeconds, skew: policy.clockSkewSeconds,
      jwksSha384: jwksSha384 ?? null,
      keySource: remoteSource ? 'remote_jwks' : 'local',
      // Never log a URL that could contain a secret query parameter.
      remoteKeySourceSha384: remoteSource ? createHash('sha384').update(remoteSource).digest('hex') : null,
      mcpResourceAudience: config.mcp.streamableHttp.resourceUrl ?? null,
      mcpAuthorizationServer: config.mcp.streamableHttp.authorizationServer ?? null,
      macKeyIds: config.macKeys?.keys.map(({ id, verifyUntil }) => ({ id, verifyUntil: verifyUntil ?? null })) ?? [],
      activeMacKeyId: config.macKeys?.activeKeyId ?? null,
      legacyMacVerification: mac?.readiness().legacyVerification.map(({ purpose, verifyUntil }) => ({ purpose, verifyUntil })) ?? [],
    };
    await audit.append({
      id: `audit_${randomUUID()}`, actor: 'operator:startup',
      type: 'security.authentication_policy.loaded', timestamp: new Date().toISOString(),
      workspaceId: config.auth.workspaceId,
      data: { ...trust, configurationSha384: createHash('sha384').update(JSON.stringify(trust)).digest('hex') },
    });
  }
  return () => {
    const authentication = auth.readiness();
    return {
      version: 'actionproxy.pqc-readiness.v1',
      application: authentication.profile === 'pqc_required' ? 'strict_token_authentication' : 'classical_or_migration',
      authentication,
      mac: mac?.readiness() ?? { state: 'legacy_unseparated', tagBits: 256 },
      alternateIdentityRoutes: authentication.profile === 'pqc_required' ? 'disabled' : 'enabled_or_configured',
      transport: { keyEstablishment: 'unknown', peerAuthentication: 'unknown', forwardedMetadataTrusted: false },
      issuer: { tokenInteroperability: authentication.observed.acceptedMlDsa65 > 0 ? 'observed' : 'unknown', upstreamIdentityAssurance: 'unknown' },
      audit: { checkpointCapability: 'available_offline', externalAnchoring: 'unknown', trustworthyTime: 'unknown' },
      deploymentReadiness: 'incomplete',
      blockers: [
        { owner: 'identity administrator', dependency: 'Issuer enrollment, recovery, federation and administrative provenance require independent verification.' },
        { owner: 'deployment operator', dependency: 'Measure each TLS hop and certificate authentication; application configuration is not negotiation evidence.' },
        { owner: 'key custodian', dependency: 'Independently provision trust pins and retain monotonic deployment versions and retirement records outside the application database.' },
        { owner: 'audit custodian', dependency: 'Retain verified checkpoints and trusted keys outside the mutable application database.' },
      ],
    };
  };
}

function staticJwksCommitment(config: ResolvedAppConfig): string | undefined {
  const maximum = 256 * 1024;
  if (config.auth.oidc.jwksJson !== undefined) {
    if (Buffer.byteLength(config.auth.oidc.jwksJson) > maximum) throw new Error('Configured JWKS snapshot exceeds the audit size limit.');
    return createHash('sha384').update(config.auth.oidc.jwksJson).digest('hex');
  }
  if (!config.auth.oidc.jwksPath) return undefined;
  let descriptor: number | undefined;
  try {
    descriptor = fs.openSync(config.auth.oidc.jwksPath, 'r');
    if (!fs.fstatSync(descriptor).isFile()) throw new Error('invalid_jwks_file');
    const buffer = Buffer.alloc(maximum + 1);
    let count = 0;
    while (count < buffer.length) {
      const read = fs.readSync(descriptor, buffer, count, buffer.length - count, null);
      if (read === 0) break;
      count += read;
    }
    if (count > maximum) throw new Error('jwks_too_large');
    return createHash('sha384').update(buffer.subarray(0, count)).digest('hex');
  } catch {
    throw new Error('Configured JWKS snapshot cannot be safely attested.');
  } finally {
    if (descriptor !== undefined) fs.closeSync(descriptor);
  }
}
