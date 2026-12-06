export type JwtAlgorithm = 'RS256' | 'ML-DSA-65';
export type AuthenticationProfile = 'legacy' | 'migration' | 'pqc_required';

/** Policy is trusted operator configuration; token fields cannot change it. */
export interface PqcAuthConfig {
  profile: AuthenticationProfile;
  allowedAlgorithms: JwtAlgorithm[];
  allowedClientIds: string[];
  retiredKeyIds: string[];
  maxTokenLifetimeSeconds: number;
  clockSkewSeconds: number;
  /** Out-of-band SHA-384 commitment to the complete independently provisioned JWKS file. */
  jwksSha384?: string;
}

export function loadPqcAuthConfig(env: NodeJS.ProcessEnv = process.env): PqcAuthConfig {
  const profile = env.ACTIONPROXY_AUTH_PROFILE ?? 'legacy';
  if (!['legacy', 'migration', 'pqc_required'].includes(profile)) {
    throw new Error('ACTIONPROXY_AUTH_PROFILE must be legacy, migration, or pqc_required.');
  }
  const algorithms = env.ACTIONPROXY_OIDC_ALLOWED_ALGORITHMS?.split(',').map((item) => item.trim());
  const allowedAlgorithms = algorithms ?? (profile === 'pqc_required' ? ['ML-DSA-65'] : ['RS256']);
  if (profile === 'migration' && !algorithms) {
    throw new Error('Migration requires explicit ACTIONPROXY_OIDC_ALLOWED_ALGORITHMS.');
  }
  const result: PqcAuthConfig = {
    profile: profile as AuthenticationProfile,
    allowedAlgorithms: allowedAlgorithms as JwtAlgorithm[],
    allowedClientIds: csv(env.ACTIONPROXY_OIDC_ALLOWED_CLIENT_IDS),
    retiredKeyIds: csv(env.ACTIONPROXY_OIDC_RETIRED_KEY_IDS),
    maxTokenLifetimeSeconds: integer(env.ACTIONPROXY_OIDC_MAX_TOKEN_LIFETIME_SECONDS, 900, 1, 86_400),
    clockSkewSeconds: integer(env.ACTIONPROXY_OIDC_CLOCK_SKEW_SECONDS, profile === 'legacy' ? 0 : 30, 0, 120),
    jwksSha384: env.ACTIONPROXY_OIDC_JWKS_SHA384,
  };
  validatePqcAuthConfig(result);
  return result;
}

export function validatePqcAuthConfig(config: PqcAuthConfig): void {
  if (!['legacy', 'migration', 'pqc_required'].includes(config.profile)) throw new Error('Invalid authentication profile.');
  if (!Array.isArray(config.allowedAlgorithms) || !config.allowedAlgorithms.length ||
      new Set(config.allowedAlgorithms).size !== config.allowedAlgorithms.length ||
      config.allowedAlgorithms.some((algorithm) => algorithm !== 'RS256' && algorithm !== 'ML-DSA-65')) {
    throw new Error('Authentication algorithms must be an explicit supported allowlist.');
  }
  const only = config.profile === 'pqc_required' ? 'ML-DSA-65' : config.profile === 'legacy' ? 'RS256' : undefined;
  if (only && (config.allowedAlgorithms.length !== 1 || config.allowedAlgorithms[0] !== only)) {
    throw new Error(`Authentication profile ${config.profile} requires only ${only}.`);
  }
  if (config.jwksSha384 !== undefined && !/^[a-f0-9]{96}$/u.test(config.jwksSha384)) throw new Error('Invalid OIDC JWKS SHA-384 commitment.');
  for (const list of [config.allowedClientIds, config.retiredKeyIds]) {
    if (!Array.isArray(list) || list.length > 128 || list.some((item) => typeof item !== 'string' || !item.trim() || item.length > 256)) {
      throw new Error('Authentication client/key identifiers are invalid.');
    }
  }
  if (!Number.isInteger(config.maxTokenLifetimeSeconds) || config.maxTokenLifetimeSeconds < 1 || config.maxTokenLifetimeSeconds > 86_400 ||
      !Number.isInteger(config.clockSkewSeconds) || config.clockSkewSeconds < 0 || config.clockSkewSeconds > 120) {
    throw new Error('Authentication lifetime or clock skew is invalid.');
  }
}

function csv(value: string | undefined): string[] {
  return value ? [...new Set(value.split(',').map((item) => item.trim()).filter(Boolean))] : [];
}

function integer(value: string | undefined, fallback: number, min: number, max: number): number {
  const parsed = value === undefined ? fallback : Number(value);
  if (!Number.isInteger(parsed) || parsed < min || parsed > max) throw new Error('Invalid OIDC lifetime/clock-skew setting.');
  return parsed;
}
