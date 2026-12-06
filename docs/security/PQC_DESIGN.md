# Post-quantum authentication design

Implemented for the Community execution-governance boundary, 6 December 2026.
This work adds an enforceable token-authentication profile. It does not label
ActionProxy, a customer's identity provider, or an entire deployment quantum-safe.

## Threat model and acceptance gates

Assume an attacker can forge signatures under a trusted classical public key.
The attacker can invent subjects, groups, scopes, audiences and expiration dates.
Policy evaluation still matters, but cannot repair an untrustworthy authenticated
identity. Short token lifetimes and a subsequently issued server receipt do not
repair signing-key forgery. RSA is not asserted to be practically broken today.
Captured TLS traffic and long-lived stored audit data have separate protection
lifetimes from access-token authenticity.

Three independently reported gates are:

1. Application: ML-DSA-65 verification, strict enforcement, action binding and
   purpose-separated MAC rotation.
2. Reference: synthetic interoperability, measured transport negotiation,
   independently provisioned JWT trust, and externally retained audit anchors.
3. Deployment: actual issuer provenance, clients, every transport hop, custody,
   enrollment/recovery/admin systems, operations and backup protection.

Independent archival provenance is a separate gate from strict token authentication.

## Profiles and cryptographic boundary

| Profile | Accepted tokens | Claim |
| --- | --- | --- |
| `legacy` (compatibility default) | RS256 only | Classical compatibility |
| `migration` | Explicit issuer-bound `RS256,ML-DSA-65` allowlist | Transition; accepting either is not hybrid authentication |
| `pqc_required` | ML-DSA-65 only | PQC JWT verification at the protected application boundary |

The initial parameter set is this project's enterprise choice, not a universal
NIST mandate or CNSA profile. ML-DSA-87 and custom composite signatures are not
implemented. RSA-PSS, larger RSA, ECDSA and Ed25519 are not PQ replacements.
ML-KEM is used for key establishment, not JWT signatures.

`jwt-algorithms.ts` imports RFC 9964 `AKP` JWKs directly through Node/OpenSSL;
`alg=ML-DSA-65`, canonical `pub` base64url, 1,952-byte public keys and 3,309-byte
signatures are checked. Verification uses the native one-shot `verify(null, ...)`
API, pure ML-DSA with empty context. No lattice math, draft encoding, or custom
ASN.1 converter is implemented. Runtime startup probes generation, native AKP
import and verification, failing closed when unavailable. Node 24.23.0/OpenSSL
3.5.9 is pinned and tested; Node 22 and earlier Node 24 patches are no longer the
supported server baseline. Algorithm support is not FIPS 140 module validation.

OIDC and MCP share strict JSON/base64url parsing and verification. Server config
binds issuer, audience, allowed client IDs, algorithm, key source and parameter
set. Header claims cannot add trust contexts. Duplicate JSON keys and key IDs,
private JWKS material, incompatible keys, unsupported critical headers, unknown
algorithms, missing subjects, and invalid signatures are rejected. Strict tokens
require `iat`, `exp`, a configured client, and non-wildcard scopes. The default
accepted lifetime is 900 seconds (configurable 1–86,400); skew defaults to 30
seconds (0–120), applies to future `iat`/`nbf`, and never extends expiry.
Workspace is server-derived; any asserted workspace must match server binding.

JWTs remain bounded at 12 KiB; JWKS at 256 KiB and 64 keys. HTTP headers are
bounded at 32 KiB. Remote legacy/migration JWKS use HTTPS, reject redirects,
time out after three seconds, cache five minutes, coalesce fetches and throttle
unknown-key refresh and failed-fetch retries. Strict uses a startup snapshot of
an independently provisioned static JWKS with an explicit SHA-384 pin; no network
JWKS fallback. Retirement is configured independently of cached keys and applies
before verification. Policy and trust changes require privileged process config
and restart, and emit a minimized `security.authentication_policy.loaded` audit
record. See the migration guide for external anti-rollback custody.

## Alternate authority paths

Strict mode rejects bootstrap/API keys and implicit local identities, disables
Slack/Telegram callbacks, channel connection routes, credential issuance and all
integration configuration routes, and supplies no notification delivery channels.
Platform/hosted/session/OAuth/native-connector extensions and injected MCP
principal resolvers fail startup under strict mode. Thus a provider callback
cannot authorize the same action through a weaker route. The UI is a static
client: its protected API calls require the same bearer profile. Community
`/v1/mcp` and `/mcp` retain per-request verification and their existing scope,
workspace and session bindings. Symmetric API keys can be reconsidered later with
an explicitly validated profile; they are conservatively disabled here.

## Symmetric authorization and historical evidence

See [MAC key lifecycle](PQC_MAC_KEYS.md) for HKDF-SHA256 domain separation,
full 256-bit tags, IDs, versioned formats and explicit retirement deadlines.
Production self-hosted startup (`NODE_ENV=production`) and every strict-profile
startup require the keyring. Local legacy demos retain their old defaults.
Receipt v2, grant MAC envelopes and MCP session v3 preserve existing action,
policy, expiration and one-time atomic dispatch bindings. No stored v1 record is
rehashed. Historical receipt MAC custody permits verification **and forgery**;
these are not independently verifiable digital signatures. Receipt MACs cover
authorization material, not the later appended outcome.

SHA-256 remains the v1 action/input/receipt/audit-chain commitment and API-key
lookup hash. Collision-sensitive long-retention export commitments use SHA-384.
Generic quantum collision resistance and second-preimage search are different
security targets; a stronger export digest does not strengthen old inner hashes.
A higher-assurance action-binding scheme would require a separate version and
migration, not a silent replacement.

Audit checkpoints sign a versioned manifest with ML-DSA-65. It binds workspace,
ordered record content, sequence/range/count, canonicalization and digest version,
predecessor, key ID and declared time. Verification requires independently
trusted keys. An independently retained anchor identifies the expected range.
This distinguishes content consistency, signer authenticity, external anchoring
and trustworthy time; no trusted timestamp service is implemented. It cannot
prove a missing tail without a later retained anchor, or retroactively authenticate
history already corrupted before checkpointing. See [audit procedure](PQC_AUDIT.md).

## Primary references

Checked on 6 December 2026: [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)
(including its July 2026 errata notice), [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final),
[RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html),
[RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html),
[RFC 7518](https://www.rfc-editor.org/rfc/rfc7518.html),
[Node 24.23 crypto](https://nodejs.org/docs/v24.23.0/api/crypto.html), and
[NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final).
The RFC errata query endpoints were unavailable in the browsing tool; no claim of
an exhaustive errata clearance is made. Recheck before rollout.
[NIST's December 3 statement](https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security)
urges accelerated migration and reassessment of timelines.
[NSA's December 2 guidance](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/)
is specifically relevant to NSS; this implementation does not claim CNSA compliance.
