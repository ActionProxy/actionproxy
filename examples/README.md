# ActionProxy examples

Start with the [guided demo](../README.md#first-run). Run commands from the
repository root unless an example says otherwise. Use one local gateway at a
time. The default development port is 8787.

## Watch policy decide

After [installing dependencies](../CONTRIBUTING.md#development-setup),
start the API and console as shown in each example. If you already have
`corepack pnpm dev` running, skip the separate `dev:server` and `dev:web`
commands. The gateway runs the allowed mock tools itself.

| Example | What to look for |
| --- | --- |
| [HTTP requests with curl](local-curl-demo/README.md) | Use Bash, curl and jq to review one mock email by ID, approve it and inspect its audit events. |
| [Scripted support agent](demo-agent/README.md) | Submit all three calls and review the email in the console. |
| [Customer support walkthrough](customer-support/README.md) | Follow the request, policy decision and human review. |

## Keep execution in your application

**Write one real file.** The [approved-file example](../README.md#try-a-real-file-write)
works with the running demo. This checkout includes the runner, so skip the
standalone download. Approve one temporary note and reject another. Compare
the two paths on disk and their audit events.

For the examples below, stop the demo first. Each example uses
`corepack pnpm dev:proxy` to disable local execution. Your runner or the MCP
wrapper consumes the grant before calling the tool.

| Example | What to look for |
| --- | --- |
| [External runner](external-runner/README.md) | A JavaScript callback waits for the exact grant. |
| [Framework integrations](framework-integrations/README.md) | Adapt the SDK helper to an existing TypeScript tool callback and return only the action ID and status. |
| [MCP demo](mcp-demo/README.md) | Run an automated check or review a pending MCP call by hand. |
| [MCP host configuration](mcp-hosts/README.md) | Point the host at the wrapper and remove direct access to the child server. |

Read the [adoption guide](../docs/ADOPTING.md) before connecting a real
tool. Review every MCP child command, including commands used for discovery.
Child processes run with the permissions of the launching user.

## Specialized examples

- [Post-quantum reference](pqc-reference/README.md) covers local authentication
  and transport checks with separate deployment requirements.
- [Streamable HTTP MCP](chatgpt-app/README.md) exercises the experimental
  protocol locally.
- [ChatGPT tunnel](chatgpt-tunnel/README.md) requires external access and
  remains experimental. The released v0.1.1 wrapper expects legacy
  `Content-Length` headers. Live tunnel interoperability is unverified.
- [Google Workspace MCP](google-workspace-mcp-demo/README.md) can read real
  mail and create a draft. The third-party server holds the OAuth credentials.
  Review that dependency first and use a dedicated test account. Live provider
  validation remains open.
