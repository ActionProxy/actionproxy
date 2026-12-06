# Operator migration guide

Use the [design](PQC_DESIGN.md), [inventory](PQC_INVENTORY.md), and actual
[validation results](PQC_VALIDATION.md) together. No production config, customer
IdP, secret, release or live deployment was changed by this implementation.

## Prerequisites and configuration

Select Node 24.23.0 using `.nvmrc`/`.node-version`, install the frozen lockfile,
and deploy the matching pinned image. For new compatible production deployments, prefer `pqc_required`. Legacy is the default authentication
profile, so operators must deliberately opt into migration/strict mode. This
release raises the supported runtime and requires a MAC keyring for nonlocal
production; stage these prerequisites before an upgrade.

Generate a private keyring without printing key bytes:

```sh
corepack pnpm pqc:mac-keygen /private/operator/keys.json mac-2026-12
```

The destination must not exist. The generator uses random bytes and mode 0600;
configure `ACTIONPROXY_MAC_KEYS_PATH` to that file. Alternatively provide
`ACTIONPROXY_MAC_KEYS_JSON` from a secret manager, never both. No key string's
length proves entropy. See [MAC format, overlap and custody](PQC_MAC_KEYS.md).

Strict profile example (public values and paths only):

```dotenv
NODE_ENV=production
ACTIONPROXY_DEPLOYMENT_MODE=self_hosted
ACTIONPROXY_HOST=127.0.0.1
ACTIONPROXY_AUTH_MODE=oidc_jwt
ACTIONPROXY_AUTH_PROFILE=pqc_required
ACTIONPROXY_OIDC_ISSUER=https://your-verified-issuer.example
ACTIONPROXY_OIDC_AUDIENCE=your-actionproxy-resource
ACTIONPROXY_OIDC_ALLOWED_CLIENT_IDS=your-verified-agent-client,your-verified-operator-client
ACTIONPROXY_OIDC_ALLOWED_ALGORITHMS=ML-DSA-65
ACTIONPROXY_OIDC_JWKS_PATH=/private/operator/trust/current-jwks.json
# Supply the independently authenticated 96-hex SHA-384 commitment, not a network-fetched assertion.
ACTIONPROXY_OIDC_JWKS_SHA384=<authenticated-jwks-sha384>
ACTIONPROXY_OIDC_RETIRED_KEY_IDS=<cumulative-retired-key-ids>
ACTIONPROXY_OIDC_MAX_TOKEN_LIFETIME_SECONDS=900
ACTIONPROXY_OIDC_CLOCK_SKEW_SECONDS=30
ACTIONPROXY_MAC_KEYS_PATH=/private/operator/keys.json
ACTIONPROXY_LOCAL_EXECUTION=disabled
```

Do not configure bootstrap keys or remote JWKS in strict mode. Standard MCP also
requires its explicit enabled flag, resource URL and matching authorization
server. MCP session keys come from the keyring. Strict mode disables provider
approvals, integration configuration and API-key issuance; approvals use scoped
PQC bearer-authenticated API requests. A browser client may supply the same
compatible bearer, but its actual login and storage path still needs validation.

## Staged rollout

1. Deploy compatible verifiers/runtime while keeping explicit legacy support.
   Generate the MAC keyring; import old verification secrets only with bounded
   deadlines. Validate receipts, grants and sessions against existing stored data.
2. Independently establish the issuer's identity provenance and public trust.
   Obtain an RFC 9964 ML-DSA-65 AKP bundle with unique key IDs, no private members,
   exact `alg`, and verification-only key operations. Do not trust an unauthenticated
   bundle or bootstrap it solely over a quantum-vulnerable authenticated channel.
3. Enable `migration` with an explicit `RS256,ML-DSA-65` allowlist, issuer and
   audience. Canary scoped synthetic identities, then approved real-provider
   test identities. Migration accepts either algorithm; it is not hybrid protection.
4. Move issuance to ML-DSA, inspect `GET /v1/security/pqc-readiness` with
   `admin:integrations` and `audit:read`, and track accepted RS256/ML-DSA,
   prohibited algorithms, key-import failures, invalid signatures and retired-key
   attempts. Counters are process-lifetime totals and reset on restart; scrape
   them into the operator's existing monitoring without tokens or claims.
5. Drain all still-valid classical tokens and legacy MAC grants/sessions, finish
   pending legacy outcome reports, and remove every MAC `legacy` verification
   bridge; strict startup rejects those bridges. Confirm clients can carry the larger
   headers and the issuer supplies `iat`, valid `client_id`/`azp`, bounded expiry,
   and required scopes. Disable incompatible channels by switching to strict;
   the server gates do this technically, including callbacks and administration.
6. Activate the pinned static trust bundle and `pqc_required`, restart all
   replicas, and verify actual API/MCP actions plus denied RS256 submissions and
   approvals. Fail startup on unsupported providers/keys; never retry as RS256.
7. Remove classical keys and add retired IDs to independently retained deployment
   policy. Restart all replicas for emergency retirement; cached trust cannot
   override the denylist. Keep the denylist and deployment revision through backup
   restore. Token revocation/introspection is not implemented; key retirement is
   issuer-key-wide, not individual-account revocation.

## Trust updates and rollback

Use `scripts/pqc-trust.ts` to validate standard compact-JWS ML-DSA-signed trust
updates against an independently provisioned administrator public key. Store the
monotonic revision/retirement ledger in an operator-owned directory outside the
application database. Stage the verified JWKS and its SHA-384 pin, then deliberately
apply the new process configuration and restart. Retain the old signed update,
new update, approval record and loaded-policy audit event. Copying a public key
out of the update itself is not independent trust. The external ledger must not
be rolled back or recreated from an application backup.

Rollback is a privileged deployment change. Reverting executable code must keep
revoked IDs, monotonic trust state and verification deadlines. Never reactivate a
retired MAC key or restore an expired session/grant. A runtime that cannot verify
the strict profile must fail; any deliberate lowering to migration is a new
security decision and loses the strict claim. Config write access is root trust:
this application cannot stop a malicious deployment administrator replacing both
code and the external ledger.

## Transport and issuer checks

The runnable `examples/pqc-reference` setup demonstrates TLS1.3
`X25519MLKEM768` and rejects classical-only peers. It preserves certificate and
hostname verification, imposes header/body/time bounds, and does not trust
forwarded headers as cryptographic evidence. Gateway HTTP is loopback-only and
must not be published separately. The ECDSA test certificate authenticates peers
classically; this is **not** full PQ transport authentication. JWT public-key
trust is provisioned separately, so it does not depend on network JWKS authenticity.

Before real rollout, run the reference probes with each supported client and
terminator, then inventory issuer endpoints, OAuth exchanges, runners/tools,
approval services (disabled in strict), Postgres/replication, backups, OTLP,
artifact updates and KMS/HSM. Retain actual negotiated-group evidence and failed
classical-peer results. No checkbox or TLS1.3 label is evidence of the group.

Actual IdP, SSO/federation, enrollment, recovery and administrative authentication
remain named blockers until the identity administrator supplies verified evidence.
The synthetic fixture is not an OAuth server or a production token-exchange
workaround. No universal CNSA/FIPS compliance claim is made.
