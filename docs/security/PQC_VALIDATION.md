# PQC validation evidence

Date: 6 December 2026. Branch: `feature/pqc-readiness-20261206`. Public integration
base: `5d54524`. The initial public candidate was `98fdd11`; the later
dependency corrections described below require a new remote validation run.
This is not a claim that every GitHub check or a production deployment has passed.
No live configuration, secrets, providers or customer settings were changed.

## Public candidate validation

For initial candidate `98fdd11`, the complete public `corepack pnpm test` run passed:
706 server, 50 web, 76 MCP-wrapper and 36 SDK tests, plus the root CLI,
contract, supply-chain and example suites. The 28 optional Postgres and three
opt-in macOS TTY tests remain skipped. All public workspace typechecks and
builds passed. The public secret scan and workflow revision checks passed.

The actual public `pqc:workflow --tls` and TLS probe passed, including one
dispatch, 26 audit records, negotiated `X25519MLKEM768`, and classical-only
peer rejection. The public CLI audit demonstration, trust command, synthetic
issuer check (including RSA rejection), and 1,600-request benchmark smoke also
passed. Integration exposed a CommonJS packaging difference in three reference
entrypoints; explicit async entrypoints fixed it without changing root module
semantics or adding packages. Docker and zero-skip Postgres remain unrun locally.

The [first remote run](https://github.com/ActionProxy/actionproxy/actions/runs/47681052447)
also passed the full test/type/build sequence, PQC TLS proof, 32 browser checks
(four visual opt-in checks skipped), packaged-wrapper smoke, secret scan and
workflow lint. Its [Docker job](https://github.com/ActionProxy/actionproxy/actions/runs/47681052447/job/146181931150)
passed memory lifecycle, runtime boundary and SQLite restart/persistence smoke
on the Node 24.23.0 image. Its [Postgres job](https://github.com/ActionProxy/actionproxy/actions/runs/47681052447/job/146181931196)
passed 58 tests across all five required storage/MCP files with zero skips on
Postgres 16.16. These results apply to `98fdd11`, before the dependency corrections.

The initial run was not fully green: the dependency gate blocked four high
advisories, and the macOS job could not start on the retired `macos-14` runner.
The correction selects `macos-15` and updates Zod to 4.6.6, Vite to 6.4.5,
ws to 8.23.0, source-map-js to 1.2.2, fast-uri to 3.1.9 and the public Vitest
lock resolution to 4.1.12. Zod record schemas now declare string keys explicitly;
an API regression checks nested JSON preservation, 400 errors, the existing
flattened error envelope and zero action creation for invalid records.
The corrected dependency audit passes with one low Fastify advisory and no
moderate reviews or high/critical exceptions. The complete corrected public suite
passed locally: 707 server, 50 web, 76 MCP-wrapper and 36 SDK tests, plus root CLI,
contract, supply-chain and example suites; 28 optional Postgres and three opt-in
macOS TTY checks remain skipped locally. The 178 focused migration tests,
workspace typechecks, builds and offline contract checks also passed. The
injected authorization workflow and audit CLI demonstration passed on the
corrected dependencies. Runtime license and CycloneDX 1.7 checks cover 63
production components.
Remote Docker/Postgres and macOS validation of this correction remain pending.

[CodeQL alert 85](https://github.com/ActionProxy/actionproxy/security/code-scanning/85)
also remains open. Source and SARIF review trace only client, principal and
workspace identifiers into the HMAC session message, not a password, API token
or stored key hash. The HMAC implementation and scanning rules remain unchanged;
the finding requires independent triage rather than a cryptographic substitution.

GitHub merge prerequisites include an independent approval and updating the
required runtime-check contexts to the pinned Node 24.23.0 jobs. No branch
protection or approval requirement was bypassed.

## Runtime and standards evidence

Node **24.23.0**, OpenSSL **3.5.9**, macOS arm64, Apple M2 Pro (12 CPUs), 32 GiB
RAM. Downloaded official Darwin arm64 archive SHA-256:
`fceeebf57c1f4f18aa6aa92114e60e3a55fa8a31210fffac52a2886b24a957c6`, matching
Node's published checksum. This download/checksum comparison itself uses the
existing distribution channel; it is not independent PQ publisher authentication.
Manifests, images, CI, development pins and release runtime checks now use 24.23.0.
The server startup probes native ML-DSA key generation, RFC 9964 AKP import and
one-shot verification; unavailable providers fail closed.

The test fixture `security/fixtures/rfc9964-ml-dsa-65.json` contains the official
RFC 9964 Appendix A.1 Figure 4 public key/signing input/signature and source checksum.
The published private seed is omitted. It verifies with the native adapter,
providing evidence independent of a locally generated sign/verify round trip.
The design document records primary-reference and errata-check limitations.

## Earlier implementation validation

Run with the pinned Node on PATH and installed frozen dependencies:

| Check | Result |
| --- | --- |
| `corepack pnpm --filter @actionproxy/server test` | 729 passed, 28 optional Postgres tests skipped |
| Focused authentication tests |26 new PQC +36 existing MCP tests passed, including official vector |
| Focused audit/trust tests |17 audit +6 trust-update tests passed, including separate CLI processes and replay rejection |
| Focused MAC/HTTP grant tests |66 passed; rotation, one-winner concurrency, outcome/replay, retirement and SQLite restart |
| `corepack pnpm --filter @actionproxy/sdk-js --filter @actionproxy/mcp-wrapper test` |36 SDK +74 MCP wrapper tests passed, including installed tarball consumer |
| `corepack pnpm -r lint` |Implementation workspace typechecks passed; public integration requires its own validation |
| `corepack pnpm build` |All workspace builds passed |
| `node --test scripts/generate-openapi.test.mjs scripts/first-run.test.mjs` |69 passed,3 opt-in macOS TTY tests skipped; CLI secret-handling process inspection passed with permission |
| OpenAPI and immutable workflow references |6 OpenAPI tests passed; generated endpoint contract and pinned GitHub Action references verified |
| Local demo configuration and supply-chain checks |26 config tests and 11 supply-chain tests passed; actual Compose recipes accept explicit development/local mode and fail closed in production without a keyring |
| `corepack pnpm pqc:workflow --tls` |Complete synthetic authorization/evidence proof passed over actual hybrid TLS |
| `node examples/pqc-reference/tls.mjs --probe` |Actual group, classical-peer rejection, certificate/hostname checks and size-limit tests passed |
| `corepack pnpm pqc:audit demo` |Raw historical chain verified, signed checkpoint/independent local anchor matched, missing record rejected |

Local sandbox initially blocked registry DNS, loopback/IPC listeners and `ps`.
Those checks were rerun with the required local permissions; sandbox failures
were not counted as successful product checks. The Docker daemon is unavailable,
so the Postgres/no-skip and container runtime checks were not run. No real IdP,
HSM/KMS, customer browser, remote tool, production ingress, backup or artifact
publisher-authentication test was performed.
The legacy unauthenticated curl demo was not rerun: it cannot exercise the new
strict bearer profile. The actual TLS workflow and endpoint/OpenAPI tests cover
the changed contract, while the existing server suite covers legacy behavior.

Separate reviewers inspected authentication/alternate-route enforcement, MAC
rotation, startup/readiness and audit/trust tooling. Review fixes included grant
outcome verification with rotated keys, normalized-route MCP audience enforcement,
bounded rate-limit state, shared keyring wiring, and removal of raw JWKS URLs from
audit configuration records. Focused regressions passed after those changes.
Final review also fixed Compose/First Run and Docker smoke to explicitly select
development/local mock mode; the production image and production guards remain
unchanged. Local container execution remains unrun; the later initial-candidate
remote container result is recorded above.

## Boundary acceptance coverage

- Valid strict ML-DSA OIDC submit, separately authenticated approval and MCP
  `tools/call`: allowed read executes once, replay does not dispatch twice,
  destructive call is denied, and email waits for a separately authenticated
  approval. Missing MCP scope and RSA tokens produce no action or dispatch.
  The actual TLS reference separately proves MCP initialization.
- Valid RSA in strict rejected before submit/approve side effects; migration
  accepts RSA only under the configured issuer/allowlist and increments legacy use.
- Tampered claims/signatures; wrong issuer/audience/client; duplicate JSON/kids;
  `none`, critical headers, wrong kty/alg/parameter set and private JWKS rejected.
- Token/JWKS byte and key-count caps; unknown-kid fetch floods bounded; malformed
  and invalid-signature paths fail without classical fallback.
- Expiry, not-before, issuance time, overlong lifetime and skew boundaries tested.
- Static trust snapshot/pin changes, key overlap, retirement and restart tested.
- API-key/bootstrap/provider/integration/credential routes cannot authorize strict
  actions; incompatible platform extensions fail startup.
- Purpose-separated full-tag MACs, explicit legacy deadlines, no expiry revival,
  unchanged exact input/policy binding, concurrent one-use consumption and
  versioned receipt/session storage tested.
- Export wrong-key, changed/reordered/missing records, external anchor mismatch,
  predecessor ranges and signed trust-update rollback tested. Original historical
  hashes stay unchanged; outer verification does not upgrade old action bindings.

## End-to-end reference

[Machine-readable workflow evidence](evidence/workflow-tls-node24.23.0.json)
records separate synthetic agent/approver identities, RSA rejection on both
boundaries, edited-dispatch rejection, eight concurrent consumers with one winner,
one local file effect, successful outcome recording, MCP initialization and
26 raw audit records signed/verified against an independently retained local
checkpoint. The workflow removes its temporary keys/data. A local separate
anchor directory demonstrates the contract; production external anchoring and
trusted time remain unverified.

[Actual TLS probe evidence](evidence/tls-node24.23.0.json) reports
TLS1.3, `X25519MLKEM768`, `TLS_AES_256_GCM_SHA384`, validated local certificate,
classical-only peer failure, invalid CA/hostname failure, 431 oversized header and
413 oversized body. An 8 KiB bearer passed the proxy. Workflow requests use actual
ML-DSA bearer tokens. Header bound 32 KiB, body bound 1 MiB; forwarded trust metadata
is stripped. **ECDSA certificate authentication and same-host plaintext backend
remain classical/local dependencies**, despite the hybrid key establishment.

## Capacity experiment

[Complete measured results](evidence/benchmark-node24.23.0.json). Run:

```sh
cd apps/server
PQC_BENCH_ITERATIONS=3000 node --max-old-space-size=128 --import tsx ../../examples/pqc-reference/benchmark.ts
```

48,000 measured requests plus 50 warmups per case, Fastify `/v1/me` injection,
identical migration verifier, concurrency 1/32, valid and invalid signatures,
256/4096 bytes claim padding, no network/IdP/TLS and no forced garbage collection.
Each batch yields to the event loop like network I/O. No authentication SLO was
supplied; these are comparative measurements, not a promised production budget.

| Algorithm / result | Claim padding | Concurrency | Requests/s | p95ms |
| --- | ---: | ---: | ---: | ---: |
| RS256 valid |256B|1|7,165|0.152|
| ML-DSA-65 valid |256B|1|3,066|0.267|
| RS256 valid |4096B|1|4,036|0.228|
| ML-DSA-65 valid |4096B|1|2,450|0.388|
| RS256 valid |4096B|32|7,057|4.172|
| ML-DSA-65 valid |4096B|32|4,228|7.422|
| RS256 invalid |4096B|32|7,022|4.080|
| ML-DSA-65 invalid |4096B|32|4,271|7.314|

ML-DSA tokens with 4096 bytes padding were 10,540 bytes, inside the 12 KiB token bound.
Peak RSS stayed under 199 MiB in the 128 MiB V8-heap experiment; final heap was 27 MiB.
RSS includes native/provider/runtime memory. This finite run does not prove
arbitrary-load stability; deploy per-IP limits and measure representative clients.
An initial injection-only harness failed the 128 MiB experiment because a continuous
microtask loop starved request cleanup; adding event-loop yields corrected the
harness, and the complete 48,000-request run passed. This finding and correction
are reported rather than treating an unbounded harness run as memory evidence.

## Compatibility and remaining deployment gates

| Combination | Evidence / next executable step | Owner |
| --- | --- | --- |
| Node 24.23/OpenSSL 3.5.9 + synthetic RFC 9964 issuer + native verifier |Tested vector, API, MCP and lifecycle; exact runtime pinned|Gateway operator|
| Reference Node TLS + Node client |Negotiated X25519MLKEM768; classical peer rejected; ECDSA auth remains|Network/client owner|
| Actual enterprise issuer/SSO |Unrun; run `check-issuer.ts` with independently pinned JWKS and two protected token files, then verify upstream enrollment/federation/recovery/admin provenance|Identity admin|
| Existing SDK/MCP package consumers |Installed tarball tests pass; reference uses real HTTP bearer headers; real host login/custody/limits unrun|Client owner|
| External runners/tools/approval services |Synthetic file runner only; provider channels disabled strict; test every downstream hop before scope expansion|Runner/provider owner|
| Postgres/container |Initial public candidate passed remote Docker smoke and 58 zero-skip Postgres tests; rerun after dependency corrections remains pending; local Docker unavailable|Database/operator|
| HSM/KMS/FIPS module |No provider selected or tested; verify ML-DSA-65 key formats, custody and actual module validation|Key custodian|
| Audit external anchoring |Local demonstration only; retain verified public keys/later checkpoints under independent administration|Audit custodian|
| Backup/artifact update/OTLP |Unknown real topology; preserve trust retirements and verify distribution/transport/custody|Deployment/release owner|

Readiness remains **incomplete** for actual deployments. A synthetic fixture,
algorithm name, transport checkbox or self-reported issuer capability is not a pass.
