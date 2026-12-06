# Audit checkpoints and operator trust updates

These offline tools are separate from token authentication. Strict ML-DSA token
verification does not depend on audit export signing. The signing key, identity
trust-update administrator key, and issuer key are separate purposes and should
be independently generated and held. Nothing here changes the existing v1 audit,
action, policy, receipt or execution-grant hashes.

## Audit checkpoint contract

`actionproxy.audit-checkpoint.v1` signs a manifest with native, pure ML-DSA-65
(`crypto.sign(null, ...)`, empty ML-DSA context). The message is the UTF-8 domain
prefix `actionproxy.audit-checkpoint.v1\n` followed by the canonical manifest.
This is an application checkpoint format, not a JWT or composite signature.
`actionproxy.canonical-json.v1` defines the serialization. The signed manifest
binds workspace, declared UTC creation time, signer key ID, representation,
canonicalization version, historical hash version, SHA-384 ordered-record
commitment, record count, first/last IDs and timestamps, first/last sequence,
and predecessor checkpoint digest. The checkpoint digest is SHA-384 over the
same domain-separated manifest bytes.

Records remain unchanged. The existing historical chain uses SHA-256 over its
original `stableStringify` representation. Export canonicalization and SHA-384
are new outer commitments; they do not reinterpret the inner bytes or upgrade
SHA-256 action-binding security. Outer SHA-384 targets a larger collision margin
than SHA-256; historical second-preimage and keyed authorization requirements
remain separate. No records are mass-rehashed.

Sequence numbers belong to the checkpoint series, not a newly invented database
column: genesis starts at 1, and each next range starts after its independently
retained predecessor. Timestamps must increase, record IDs must be unique within
an export, and a new range cannot overlap its predecessor's timestamps. Operators
must export the complete intended workspace range. A signer authenticates the
snapshot it observed; it cannot prove that a compromised source omitted history
before the first checkpoint.

The API export is redacted and newest-first. Use `redacted-export` and `--reverse`
for it; redaction prevents recomputing inner stored hashes from those bytes. A raw
database/JSONL snapshot uses `stored-records`. Both preserve the inner fields and
report `historicalInnerHashes: preserved-not-revalidated`. Verify the historical
raw chain separately before export. No key embedded in an export is trusted.

## Reproducible audit procedure

Run from the repository root on Node 24.23.0, with dependencies installed:

```sh
corepack pnpm --filter @actionproxy/server exec tsx ../../scripts/pqc-audit.ts demo
```

The demo creates three synthetic chained JSONL records, verifies the old chain,
signs the raw snapshot, and retains a public key and expected anchor in a separate
`operator-retained` directory. It verifies the checkpoint and rejects a missing
record. Private keys are mode 0600 and never printed. The local directory
separation is an executable anchoring demonstration, not evidence of a production
WORM store, remote archival service, or trusted timestamp.

Operator commands (replace paths with independently controlled locations):

```sh
corepack pnpm --filter @actionproxy/server exec tsx ../../scripts/pqc-audit.ts generate-key --private-key /operator/audit-private.pem --public-key /retained/audit-public.pem
corepack pnpm --filter @actionproxy/server exec tsx ../../scripts/pqc-audit.ts sign --input /snapshots/export.json --workspace workspace-1 --key-id audit-2026-12 --private-key /operator/audit-private.pem --representation redacted-export --reverse --output /exports/checkpoint.json --anchor-output /operator/checkpoint.anchor.json
corepack pnpm --filter @actionproxy/server exec tsx ../../scripts/pqc-audit.ts verify --input /exports/checkpoint.json --key-id audit-2026-12 --public-key /retained/audit-public.pem --anchor /retained/checkpoint.anchor.json
```

After signing, independently retain the candidate anchor at the verifier's
`/retained/checkpoint.anchor.json`, with the public trust key and the operator's
approved key-ID mapping. Use storage under different administrative control or an
existing immutable archival facility. Do not read the expected anchor from the
export's own mutable storage. Copying it is an explicit operator step; `sign`
reports `operator-retention-required` until that step is performed. Supply
`--previous-anchor` when signing or verifying a continued range. For key rotation,
provision a new public key independently and retain old public keys for old
checkpoints. An ML-DSA public key cannot create signatures, unlike retained HMAC
receipt secrets. Private signing-key compromise remains a separate incident.

Verification distinguishes content consistency, signer authenticity, external
anchor matching, predecessor continuity and trustworthy time. `--unanchored`
requires explicit acknowledgement and reports anchoring unverified. Declared
creation time is signed, but trustworthy time is always unverified. A missing,
reordered or modified record fails within the expected anchored range. A valid
older checkpoint only reveals tail truncation when the verifier retained a later
expected anchor. There is no retroactive authenticity for already compromised
history and no claim that all required events were originally recorded.

Input is limited to 64 MiB, 100,000 records and JSON depth 64; duplicate keys and
trailing JSON are rejected. Split larger exports into anchored consecutive ranges.
Files are written exclusively to avoid overwriting operator evidence. The offline
CLI exposes no private keys, raw records or tokens through success output.

## Independently authenticated JWT trust updates

`scripts/pqc-trust.ts` uses standard RFC 9964 compact JWS, `alg: ML-DSA-65`,
`typ: actionproxy-trust+jws`, and a pinned administrator `kid`. The signed JSON
payload is:

```json
{
  "version": "actionproxy.oidc-trust.v1",
  "revision": 1,
  "issuer": "https://issuer.example",
  "audience": "gateway",
  "keys": ["replace with complete public ML-DSA-65 AKP JWK objects"],
  "retiredKeyIds": []
}
```

The placeholder above is not accepted as a JWK. Supply actual public `AKP` keys
with `alg: ML-DSA-65`, canonical base64url `pub`, unique `kid`, and no private
material. This strict workflow does not stage RSA keys. The initial administrator
SPKI public key must arrive by an independently authenticated mechanism; a key
downloaded solely over classically authenticated TLS does not establish PQ trust.

```sh
corepack pnpm --filter @actionproxy/server exec tsx ../../scripts/pqc-trust.ts init --state /retained/trust-ledger.json --issuer https://issuer.example --audience gateway --key-id trust-admin-1 --public-key /retained/trust-admin-public.pem
corepack pnpm --filter @actionproxy/server exec tsx ../../scripts/pqc-trust.ts sign --input /operator/bundle.json --key-id trust-admin-1 --private-key /offline/trust-admin-private.pem --output /operator/bundle.jws
corepack pnpm --filter @actionproxy/server exec tsx ../../scripts/pqc-trust.ts stage --input /operator/bundle.jws --state /retained/trust-ledger.json --public-key /retained/trust-admin-public.pem --directory /operator/stage-1
```

`init` refuses to overwrite the ledger. Each `stage` checks the pinned admin-key
fingerprint, issuer and audience; requires a strictly increasing revision; unions
retired IDs with the retained ledger; and rejects reuse of any retired ID. The
ledger survives process restart and must not be restored from application backups.
The operator records the generated revision in the independent deployment change
record, then applies `jwks.json`, the `configuration.json` SHA-384 pin and retired
IDs through privileged deployment configuration and restart.
Staging never edits running server configuration. The server records loaded trust
policy in its audit trail; retain the signed update and operator approval outside
the application as well. A compromised deployment administrator who can replace
code, config and ledger remains outside this protection boundary.

Staging uses an exclusive ledger lock, new mode-0600 files, fsync and atomic ledger
replacement. `READY.json` appears only after the ledger update is durable. Never
apply an incomplete stage or one whose revision does not match the retained
ledger. A crash can leave an incomplete directory or lock; inspect and remove
those only after proving no updater is running. If the ledger advanced before the
ready marker, obtain a newly signed higher revision instead of resetting the
ledger. Retain the previous ledger in independently protected operator backups;
administrator-key rotation or ledger recovery is an explicitly reviewed trust
reprovisioning operation, not automatic first-use trust.

Trust input files are bounded at 512 KiB; payloads at 256 KiB, 32 live keys and
128 retirement IDs (matching the server policy limit). Key IDs use bounded ASCII
letters, digits, period, underscore, colon and hyphen so CSV deployment settings
do not reinterpret them. The capacity limits fail closed and require a controlled
ledger migration when reached. Replaying old signed updates, even with a valid
signature, is rejected. No production issuer or administrator has been configured
or tested by this local demonstration.
