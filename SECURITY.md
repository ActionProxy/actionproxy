# Security policy

## Reporting a vulnerability

Use **Report a vulnerability** on the [repository Security page](https://github.com/ActionProxy/actionproxy/security)
to send a [private report](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/report-privately).
Keep details out of public issues, pull requests and discussions.

If private reporting is unavailable, open an issue containing **only**
`Private security reporting unavailable`. Maintainers will restore the private
channel before requesting details.

In the private report, include the affected tag or commit, authentication
and storage modes, steps to reproduce with synthetic data, and what access
the issue would give someone. For an approval issue, describe the proposed
input, the decision and whether the tool actually ran. Remove tokens, keys,
customer data and private URLs from logs, screenshots and audit evidence.

## Supported versions

ActionProxy is a pre-1.0 developer preview. Security fixes go to `main` until
release branches exist. Check the [release status](docs/OSS_TEST_STATUS.md#current-release-status)
before assuming a source fix is in a tagged checkout or an npm package.

## Trust boundaries

**The local demo grants administrator access without authentication.**
Keep it on a trusted machine. Anyone who can reach the unauthenticated
gateway can act as the local admin. The Compose recipe binds inside the
container and publishes only to `127.0.0.1`. Never expose that demo through
a public port or reverse proxy. Reserve `ACTIONPROXY_ALLOW_UNSAFE_LOCAL_BIND`
for intentional local container use with loopback-only publication.

For a self-hosted evaluation, read the [security model](docs/SECURITY_MODEL.md)
and [threat model](docs/THREAT_MODEL.md#core-gateway). Start with these checks.

1. **Authenticate the caller.** Use `ACTIONPROXY_DEPLOYMENT_MODE=self_hosted`
   and select `api_key` or `oidc_jwt` for `ACTIONPROXY_AUTH_MODE`. Restrict
   scopes, separate submitters from approvers and protect transport. The
   [experimental HTTP MCP endpoint](docs/CHATGPT_MCP.md) requires OIDC and
   an external OAuth authorization server.
2. **Provision keys outside the checkout.** Nonlocal production startup
   requires a [MAC keyring](docs/security/PQC_MAC_KEYS.md) via
   `ACTIONPROXY_MAC_KEYS_PATH` or secret injection with
   `ACTIONPROXY_MAC_KEYS_JSON`. A legacy grant secret alone is insufficient.
3. **Close alternate paths.** Keep downstream credentials with a trusted
   runner. Remove the agent's direct access to the same tools. Require the
   runner to consume the matching grant before dispatch and report the result.
   If a report fails, check the downstream state before any retry.
4. **Review executable configuration.** MCP stdio discovery runs child
   commands with the process's permissions and provides no sandbox.
   Server-side discovery defaults to off. Enable
   `ACTIONPROXY_MCP_STDIO_DISCOVERY_ENABLED` only for trusted profiles and
   administrators. Saving profiles and generating YAML work without it.

## Audit data custody

Proposals, original and edited inputs, receipts and results can contain raw
sensitive data. Response redaction leaves the stored values intact. Minimize
what you submit, restrict access to [storage](docs/STORAGE.md), and protect
JSONL files, databases, Docker volumes, exports and backups.

The hash chain checks consistency of the events examined. Verification can
cover only a recent window. An administrator with write access to the store
could replace local history. See the [audit checkpoint guide](docs/security/PQC_AUDIT.md)
for the separate work of retaining trusted evidence outside the gateway.

These controls do not establish complete production authorization, managed
tenant isolation or compliance certification.
