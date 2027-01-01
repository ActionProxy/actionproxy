# ActionProxy MCP wrapper

Keep your existing stdio MCP server and its credentials. Register **only the
wrapper** with your host. The wrapper discovers the server's tools and checks
each call with a separate ActionProxy gateway before forwarding it.

| Connection | What travels over it |
| --- | --- |
| Host → wrapper | MCP discovery and tool requests over stdio |
| Wrapper → gateway | HTTP proposals, decisions, grant consumption and outcomes |
| Wrapper → downstream server | Discovery, then calls with the approved arguments over stdio |

**Check framing first.** For a host that sends one JSON-RPC message per
line, use the source build. The released `@actionproxy/mcp-wrapper@0.1.1`
expects legacy `Content-Length` headers from the host. A newline-only host
can stall during initialization. The downstream connection has a separate
[framing setting](#config).

## Try the three mock tools

Use a clean ActionProxy source checkout, Node.js 24.23.0 or a later 24.x
release and Corepack. Stop any other gateway on port 8787. The local
development gateway grants implicit administrator access. Keep it on
loopback and use only sample data.

**Terminal 1 · Start the gateway** from the checkout root. Proxy mode
disables the gateway's own mock execution.

```bash
corepack pnpm install --frozen-lockfile &&
corepack pnpm dev:proxy
```

**Terminal 2 · Start the console** from the same root.

```bash
corepack pnpm dev:web
```

**Terminal 3 · Run a local test host.** Review the bundled
`examples/mcp-demo/actionproxy.mcp.yaml` and `server.mjs` first. This
command builds the wrapper and launches the configured mock server.

```bash
corepack pnpm demo:mcp:manual
```

1. Watch `docs.search` return a result. No review is needed.
2. When the email pauses, open [Approvals](http://127.0.0.1:5173/#/approvals).
   Select the pending email and expand **Technical details and integrity evidence**.
   Match **Approval** to the printed approval ID and review the mock message to
   `customer@example.com`. Choose **Approve exact proposal** within two
   minutes.
3. Check the terminal for the mock result and the blocked
   `dangerous.delete_customer` call. In [Audit](http://127.0.0.1:5173/#/audit),
   look for one grant consumption for the email and none for the deletion.

No provider account or model is required. Stop the gateway and console with
Ctrl+C when finished.

## Register with a host

For the same demo, keep the first two terminals running and print commands
for Codex, Claude Code and generic stdio hosts using your checkout's paths.

```bash
corepack pnpm demo:mcp:hosts
```

Review the output before registering anything. Remove direct entries for
the downstream server and check for equivalent shell, network or native
tools. Those paths can bypass the wrapper. See the
[host examples](https://github.com/ActionProxy/actionproxy/tree/main/examples/mcp-hosts).

## Config

For your own project, put `actionproxy.mcp.yaml` alongside a reviewed
stdio server. This example assumes that `server.mjs` already exists and
accepts newline-delimited messages.

```yaml
actionproxy:
  baseUrl: http://127.0.0.1:8787
  agentId: support-tools
  approvalPollIntervalMs: 1000
  approvalTimeoutMs: 120000
  requestTimeoutMs: 30000

servers:
  support:
    command: node
    args: ["./server.mjs"]
    stdioFraming: newline
    requestTimeoutMs: 30000
```

- **Working directory.** Child paths resolve from the configuration
  directory by default. Set `servers.support.cwd` to change it.
- **Framing.** The source wrapper uses the host's first message to select
  newline or legacy framing. Each child defaults to `content-length`, as
  used by the bundled mock. Set `stdioFraming: newline` for each standard
  stdio child. Changing this setting cannot fix a host-side mismatch.
- **Policy.** Edit the gateway's policy to decide which tools require
  review. The optional `policies` mapping in the wrapper documents intent
  only. Verify the actual rule and attempt history in the gateway.
- **Endpoint.** `ACTIONPROXY_BASE_URL` overrides `actionproxy.baseUrl`.
  Check the resolved destination before supplying any credential.

### Check configuration before discovery

From the source checkout after building, inspect the bundled configuration.
Substitute the full path to your own file to check your project.

```bash
node packages/mcp-wrapper/dist/index.js doctor \
  --config examples/mcp-demo/actionproxy.mcp.yaml --json
```

Static doctor starts no child. **Discovery runs every configured command
with your OS privileges.** A child can act at startup. Review the commands
and isolate the processes before opting in.

```bash
node packages/mcp-wrapper/dist/index.js doctor \
  --config examples/mcp-demo/actionproxy.mcp.yaml --discover --json
```

Discovery sends `initialize` and `tools/list`, then closes each process.
For the mock, expect `verified` and exactly three tools. Neither mode
contacts the gateway or sends `tools/call`. Inspect `unverified` in the
`actionproxy.tool-plane-report.v1` report. Doctor cannot inspect host
registration, enforce policy or establish that the host has no bypass.

## Install in another project

### Source-tarball fallback

For newline-delimited hosts, pack from the ActionProxy checkout after the
frozen install. Packing builds the wrapper.

```bash
corepack pnpm --filter @actionproxy/mcp-wrapper pack \
  --out actionproxy-mcp-wrapper-0.2.1.tgz
```

From your application directory, install the archive using its actual path.
Record the source revision and archive digest before installing. Verify
registry packages separately using the npm checks below.

```bash
npm install /absolute/path/to/actionproxy/actionproxy-mcp-wrapper-0.2.1.tgz
```

### Released wrapper for legacy hosts

Only use this alternative for a host supporting `Content-Length` framing.
Check the exact package, repository, integrity and provenance first.
If the lookup fails, investigate the registry and package name.

```bash
npm view @actionproxy/mcp-wrapper@0.1.1 version dist.integrity repository.url dist.attestations
```

```bash
npm install --save-exact @actionproxy/mcp-wrapper@0.1.1
```

### Register an npm-installed wrapper

With either installation, run the static check from your application root.

```bash
node node_modules/@actionproxy/mcp-wrapper/dist/index.js doctor \
  --config actionproxy.mcp.yaml --json
```

Then configure your host using absolute paths. It can start in a different
directory. Use forward slashes on Windows.

```json
{
  "mcpServers": {
    "actionproxy": {
      "command": "node",
      "args": [
        "/absolute/path/to/project/node_modules/@actionproxy/mcp-wrapper/dist/index.js",
        "wrap",
        "--config",
        "/absolute/path/to/project/actionproxy.mcp.yaml"
      ]
    }
  }
}
```

## Credentials and cancellation

For an authenticated gateway, set `actionproxy.bearerTokenEnv` to the **name**
of a protected environment variable. Give the wrapper service account
`tool_call:submit`, `tool_call:read` and `execution_grant:consume`. Keep
approval authority separate. Inline `token`, `bearerToken` and `apiKey`
entries are rejected.

Children inherit a limited OS environment plus explicit `env` entries.
Use `envPassthrough` for selected existing variables by name. A missing
variable fails startup. The gateway bearer variable is excluded even with
different casing. Child stderr is drained without copying raw text into
ordinary wrapper logs. Run trusted children under restricted accounts.

`cancelPendingOnAbort` defaults to `false`. If enabled, a cancelled request
or expired approval wait asks the gateway to cancel the pending proposal.
The cancellation endpoint requires `approval:reject`. Without that scope,
or if a reviewer wins the race, inspect the authoritative gateway state.
An abandoned approval wait does not resume dispatch. Cancelling a request
after forwarding it cannot guarantee that the child stopped. Check the
downstream record before any retry. Closing host stdin in this source build
cancels active requests and closes downstream processes.

## Behavior

A `tools/call` goes to `POST /v1/mcp/tool-calls` for policy evaluation.
Blocked and rejected requests return an MCP error. Pending requests wait.
The wrapper forwards the final arguments only after successful consumption
of the exact grant. It reports the outcome before releasing a result.

In this source build, both newline and Content-Length frames require valid
UTF-8 JSON with unique object keys and at most 64 levels of nesting. Use
strings for integers outside JavaScript's safe range. The wrapper rejects
non-finite numbers, numbers that underflow to zero, NUL characters and
unpaired surrogates.

Custom gateways must return the same consumed grant with the outcome.
The wrapper checks the action, tool, input and policy hashes, timestamps
and any receipt IDs and hashes. It keeps a separate copy of the approved
arguments while waiting for grant confirmation.

**If the result is missing, inspect the attempt before retrying.** A timeout
after dispatch is reported as `timed_out`. A disconnect, malformed result or
other ambiguous transport failure can produce `unknown_outcome`. Failed
reporting withholds the result even when the tool already ran. Compare
gateway and downstream records. The wrapper never retries those effects
automatically.

### Session and result evidence

- The wrapper derives the `Idempotency-Key` from a random transport-session
  nonce and typed JSON-RPC request ID. Numeric `1` and string `"1"` differ.
  Changed arguments with the same ID can conflict. Notifications without
  IDs cannot dispatch. Restarting loses session deduplication.
- The wrapper sends a random process UUID in `X-ActionProxy-MCP-Session-Id`.
  The gateway derives an opaque scope from it and trusted adapter, transport,
  principal and workspace context. A process can span conversations.
- For results passed to the model, including valid `isError: true` results,
  `actionproxy.result-delivery.v1` records a visibility flag, canonical
  SHA-256 hash and byte count. Transport exceptions return a static message
  without raw child exception text.
- Administrator-reviewed `resultSource` labels describe provenance.
  `influence` rules can preserve or tighten later decisions. Content and
  `_meta` cannot grant authority. `instructionAuthority: none` records a
  policy fact without rewriting the child payload or detecting injections.
- Start a fresh wrapper and clear prior agent context where possible when
  enabling influence rules. Earlier reads are outside the new scope.
  Restarting a wrapper cannot clear model memory.

## Support and security

[Adoption guide](https://github.com/ActionProxy/actionproxy/blob/main/docs/ADOPTING.md)
· [Release schema](https://actionproxy.com/schemas/actionproxy.mcp-wrapper.v1.schema.json)
· [GitHub Issues](https://github.com/ActionProxy/actionproxy/issues)

Report suspected vulnerabilities through the
[security policy](https://github.com/ActionProxy/actionproxy/security/policy).
Keep credentials and sensitive evidence out of public issues.
