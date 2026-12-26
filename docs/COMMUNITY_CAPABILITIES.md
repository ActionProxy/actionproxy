# ActionProxy Community capabilities

Community is a self-hosted approval gateway for AI agent tool calls. The
gateway evaluates policy, records approvals and issues execution grants.
Your application owns the tools and credentials. The local demo runs
deterministic mocks.

## What you can use

| Area | Capability |
| --- | --- |
| [Policy](POLICY_SPEC.md) | Allow, deny or require approval. The default policy sends unknown tools to review. |
| [Approval](APPROVAL_CHANNELS.md) | Review in the web console, preserve original and edited inputs, and configure Slack, Telegram, email outbox or SMTP notifications. |
| [Execution](EXTERNAL_RUNNERS_MCP.md) | Consume a single-use grant for the exact reviewed operation. The runner reports the outcome for audit. |
| [Console](assets/actionproxy-quickstart.png) | Run the guided demo, simulate policy, review approvals, inspect the runner queue and verify audit history. |
| [Storage](STORAGE.md) | Choose memory, SQLite or Postgres. Use a single audit writer. |
| [Security](SECURITY_MODEL.md) | API keys or OIDC JWT authentication, scoped routes, approval groups, response redaction and hash-chained audit events. |
| [Content influence](THREAT_MODEL.md#verified-mcp-content-influence-addendum) | Restrict later actions based on source labels along supported MCP paths. This does not detect prompt injection. |

## Source checkout and released packages

The gateway builds from source. The [v0.1.1 release](OSS_TEST_STATUS.md#current-release-status)
includes the npm packages `@actionproxy/sdk-js@0.1.1` and
`@actionproxy/mcp-wrapper@0.1.1`. The released wrapper expects
`Content-Length` headers. Newline-only hosts need the source wrapper.
The [adoption guide](ADOPTING.md) covers package verification, local
tarballs and the HTTP grant lifecycle.

## Experimental integrations

- [Streamable HTTP MCP](CHATGPT_MCP.md) uses an external OAuth 2.1
  authorization server. The endpoint is an OAuth resource server.
- The [ChatGPT tunnel](../examples/chatgpt-tunnel/README.md) uses three mock
  tools. Live interoperability remains unverified. The optional
  `tunnel-client` v0.0.10 installer requires explicit consent, checks the
  pinned digest and leaves macOS security controls in place. The binary
  runs with the user's permissions and is outside ActionProxy's SBOM.
  Review [installation and removal limits](SECURITY_MODEL.md#posture) before use.
- The [Google Workspace example](../examples/google-workspace-mcp-demo/README.md)
  can search real mail and create an approved draft. A third-party MCP
  process holds OAuth credentials. ActionProxy neither sandboxes the
  process nor covers it in the SBOM. Review its dependencies and use a
  dedicated test account. Live provider validation remains open.

## What stays outside the gateway

ActionProxy provides no hosted control plane, native production SaaS
connectors, agent runtime, chatbot, browser, workflow builder, billing,
organization provisioning, SCIM or SAML. Operators own access control,
availability, transport, key custody, retention and recovery.

- The gateway governs requests routed through it. Prevent the agent from
  reaching the same tools directly through credentials, shell commands or
  network access.
- Separate approvals for the same business operation can create multiple
  effects. Your executor owns downstream deduplication and recovery after
  uncertain outcomes.
- Local unauthenticated mode grants admin access. Keep it on loopback.
  Stored data can contain raw inputs and results. The audit chain has no
  independent anchor by default.

Review the [threat model](THREAT_MODEL.md#core-gateway) and
[remaining live checks](OSS_TEST_STATUS.md) before using real tools.
Community is a developer preview and does not establish complete production
authorization or compliance.
