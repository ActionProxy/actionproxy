# Synthetic PQC reference

Test-only identities and local effects. This is not an OAuth server, provider
capability claim, or a complete PQ-authenticated deployment. Use Node **24.23.0**
(OpenSSL 3.5.9), the frozen lockfile, and an `openssl` executable for temporary
one-day ECDSA test certificates.

From the repository root:

```sh
nvm use
corepack pnpm install --frozen-lockfile
corepack pnpm pqc:workflow --tls
node examples/pqc-reference/tls.mjs --probe
corepack pnpm pqc:audit demo
corepack pnpm pqc:benchmark
```

The workflow creates fresh ML-DSA-65 synthetic issuer keys, an RFC 9964 AKP JWKS,
a strict-profile gateway, purpose-separated random MAC keys, a local TLS proxy,
and separate agent/approver identities. It submits and approves one local
external action, rejects RSA and edited input, races eight grant consumers,
performs exactly one file append, reports outcome, initializes MCP, signs the
raw audit records and checks an independently retained local anchor. Temporary
keys, bearer tokens and private inputs are never printed; workflow temporary
directories are removed after success/failure. The audit CLI demonstration keeps
its separate evidence directory and reports its path for inspection.

The TLS probe checks actual TLS1.3 `X25519MLKEM768` negotiation, classical-only
peer failure, invalid CA/hostname failure, oversized headers/body rejection and
forwarded-header stripping. The certificate remains **classical ECDSA**. The
backend is plaintext same-host loopback; isolate it from other networks and
untrusted local principals. A production certificate and PQ peer authentication
are independent deployment dependencies. No trust-on-first-use JWKS is used.

To run the reference terminator in front of an already configured loopback gateway:

```sh
node examples/pqc-reference/tls.mjs --serve http://127.0.0.1:8787 /private/operator/cert.pem /private/operator/key.pem 9443
```

It binds loopback only, supports no classical key-establishment fallback, limits
headers to 32 KiB/128 headers and each body to 1 MiB, and has bounded handshake,
request and backend timeouts. It forwards no identity or transport assurance
from `Forwarded`, `X-Forwarded-*`, or `X-Real-IP` headers. Do not publish the
plaintext gateway separately. This example is a testable reference, not a
managed production proxy or a browser compatibility promise.

The benchmark compares RS256 and ML-DSA-65 through `/v1/me` using identical
migration policy, 256/4096-byte claim padding, valid/invalid signatures, and
concurrency 1/32. Injection is not a network benchmark. For the recorded bounded
heap experiment:

```sh
cd apps/server
PQC_BENCH_ITERATIONS=3000 node --max-old-space-size=128 --import tsx ../../examples/pqc-reference/benchmark.ts
```

Real-issuer integration remains explicitly **unrun**. Obtain two real test access
tokens through the issuer's supported client flow, one for the API audience and
one for MCP, and save them in owner-only files. Configure the strict environment
and independently authenticated JWKS pin as in the migration guide, then run:

```sh
cd apps/server
node --import tsx ../../examples/pqc-reference/check-issuer.ts /private/operator/api-token /private/operator/mcp-token
```

This offline check reports token interoperability without exposing claims. It
cannot attest enrollment, federation, recovery, issuer administration, client
custody or transport. Those remain the identity/network owners' responsibilities.

See [migration](../../docs/security/PQC_MIGRATION.md),
[validation](../../docs/security/PQC_VALIDATION.md), and
[audit/trust procedures](../../docs/security/PQC_AUDIT.md).
