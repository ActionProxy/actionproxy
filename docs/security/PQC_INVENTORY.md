# Cryptographic inventory and authority paths

Evidence date: 6 December 2026. Public integration base: `5d54524`. The local
RSA-only finding, shared grant/receipt secret, v1 SHA-256 bindings and Telegram
80-bit tag were revalidated. This is a source inventory, not a production asset
scan. Owners below are operational responsibilities, not invented personnel.

| Boundary/use | Algorithm and key source | Protection lifetime | Owner / upgrade and evidence |
| --- | --- | --- | --- |
| Generic `/v1` and stdio adapter auth | Legacy RS256 or configured migration; strict ML-DSA-65 AKP public JWKS | Token validity and identity authenticity | Identity admin: `security/auth-service.ts`, `jwt-algorithms.ts`; strict requires independently pinned local trust |
| Standard `/mcp` | Same verifier; exact resource audience and configured client; no API/bootstrap keys | Every request, including session continuation | Gateway operator: `routes/mcp.ts`, `security/http-security.ts`; synthetic tests only |
| UI | Static UI presents bearer to `/v1`; Community has no separate authenticated cookie identity | Per API request; browser token custody | Client owner: test actual browser/header limits; upstream login unverified |
| Bootstrap/service accounts/API keys | Bootstrap operator secret; generated API keys 32 random bytes, SHA-256 stored lookup hash | Until revoke; transport confidentiality while used | Operator: `auth-service.ts`; **disabled** in strict, including key issuance routes |
| Grant authentication | HMAC-SHA256 full 256-bit tags; HKDF purpose `execution_grant` | Bounded grant expiry and single atomic consumption | Gateway key custodian: `execution-grants.ts`; keyring active/verification-only keys |
| Grant deterministic IDs | Separate HKDF purpose `execution_grant_id` | Idempotent issuance and replay binding | Gateway key custodian; old/new issuance does not bypass stored transitions |
| Action receipts | HMAC-SHA256 full tags, dedicated HKDF `receipt`, version 2 | Operational or archival retention specified by owner | `action-receipts.ts`; retained secrets can forge; outcome is not covered by receipt MAC |
| MCP sessions | HMAC-SHA256 full tags, dedicated HKDF `mcp_session`, version 3 | Session TTL, plus valid bearer on every request | `mcp-session.ts`; binding includes principal/client/resource/protocol; legacy explicit deadline |
| Approval nonce | 32-byte random opaque nonce | Approval validity | Gateway; nonce never substitutes for authenticated approver authority |
| Slack callbacks | Provider HMAC-SHA256 full tags, timestamp plus mapped user | Online callback window | Approval service owner; provider user/account/admin provenance and TLS unknown; callback and delivery disabled strict |
| Telegram connection | Legacy truncated HMAC-SHA256, 20 hex characters / 80-bit tag, 24h link, not one-time | Online connect window; 64-character provider start cap | Approval service owner; provider webhook secret is also required; strict disables connect/poll/callback/delivery. See MAC guide assessment |
| Email/Teams approval delivery | Outbox or configured SMTP/provider transport; email nonce is not standalone bearer authorization | Message/link validity plus mailbox confidentiality | Approval owner; no deliveries in strict; provider TLS and mailbox recovery unknown |
| Action/request/review/input/receipt hashes | Existing SHA-256 canonical v1 commitments | Active approval/execution and retained records | Gateway; unchanged exact historical bytes; collision and second-preimage targets differ |
| Audit chain | SHA-256 append-only chaining, not an independent signature | Audit retention | Database/audit operator; rewrite of entire mutable chain is outside standalone chain detection |
| New audit checkpoints | ML-DSA-65, separate offline private key; SHA-384 outer content/manifest commitments | Owner's retained evidence lifetime | Audit custodian: `audit-checkpoints.ts`, CLI; independent public key and later expected anchor required |
| Platform connector storage/state | AES-256-GCM (12-byte IV) and HMAC from SHA-256-derived configured secret | Credential lifetime | Platform owner: `connector-token-crypto.ts`; entire platform composition rejected strict; future separate assessment required |
| Local ingress reference | TLS1.3 X25519MLKEM768 only; ECDSA certificate | Session confidentiality; recorded traffic retention | Network operator; real group measured; certificate peer authentication remains classical |
| JWT trust distribution | Independently supplied JWKS SHA-384 commitment; startup snapshot | Key validity, including retirement | Key custodian; ML-DSA signed versioned update tooling; external monotonic state; no TOFU network bootstrap |
| JWKS/discovery/OAuth outside strict | HTTPS JWKS; discovery/authorization flows belong to external issuer/client | Token identity and discovery authenticity | Identity/network admins: remote transport and certificate algorithms unknown; no PQ claim |
| Runner/downstream MCP/business tool | Operator-managed HTTPS/TLS or stdio process | Each dispatched action and data retention | Runner owner: no live tools invoked; SDK/wrapper bearer custody, downstream auth and all network hops require tests |
| SQLite/JSONL/local artifacts | Filesystem access controls; records can contain sensitive original and edited input | Retention/backup lifetime | Storage owner: reference uses local synthetic data; no encryption-at-rest guarantee |
| Postgres | Configured connection string/TLS; at-rest/backups externally managed | Database and backup retention | Database owner: actual TLS group/cert, disk, replication, backup keys **unknown** |
| Backups/restore | Deployment-specific encryption/signature/immutability | Long retention and recovery | Backup owner: protect MAC/JWT retirement state and external checkpoints; restoring stale trust is forbidden |
| Software artifact updates | HTTPS, package integrity hashes and existing release controls; third-party runtime distribution remains a separate trust dependency | Software lifecycle | Release operator: not independent PQ publisher authenticity; signing root and update-channel assurance unverified |
| HSM/KMS | No selected production PQ module integrated by this task | Signing-key custody lifetime | Key custodian: validate ML-DSA-65 key formats/provider and module certificate; no HSM/FIPS 140 evidence |
| Telemetry | Optional OTLP endpoint/headers; no tokens in new diagnostics | Operational evidence retention | Observability owner: outbound TLS/exporter and access control unknown; disable in reference |

## Authority coverage

Every action submission (`/v1/tool-calls`, `/v1/mcp/tool-calls`, `/mcp`), approval,
rejection, cancellation, policy write, approver administration and grant
consume/outcome route passes the common authentication hooks and existing scope
checks. In strict mode, integration administration and credential issuance are
technically blocked before their handlers. Public health, protected-resource
metadata and static GET assets confer no action authority. Notifications have an
empty provider set. Existing Slack/Telegram callback routes are not registered,
and the global gate rejects their paths before public exemptions. The entire
extended platform composition is rejected rather than asserting an unreviewed
hosted UI-session, connector or transport-identity path is PQC authenticated.

## Deployment blockers that code alone cannot remove

- Identity admin must verify issuer token support and all upstream SAML/OIDC
  federation, enrollment, account recovery, administrator access and token
  exchange. A PQ signature on an identity derived from a forgeable upstream
  assertion does not repair it. No real provider was exercised.
- Network/client owners must measure every actual TLS hop and document peer
  authentication separately. The reference ECDSA certificate remains classical.
- Key custodian must provision trust independently, enforce monotonic signed
  updates outside the mutable database, preserve retirements on restore, and
  document HSM/KMS capability where used.
- Audit custodian must externally retain checkpoints and trusted public keys.
  The local demonstration is not an organizational anchoring service or timestamp.
- Storage/backup and release owners must inventory their actual encryption,
  update trust and retention requirements. Source code supplies no deployment facts.
