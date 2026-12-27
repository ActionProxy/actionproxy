# Troubleshooting

## Quickstart did not open

Check how you started the [local demo](../README.md#first-run).
Each method opens a different address.

- **Compose** opens the [container console](http://127.0.0.1:8787/app#/demo).
  Run `docker compose ps` and check that the gateway is healthy.
- **macOS launcher** prints the Quickstart URL with `./actionproxy status`.
  The assigned port can change after a restart.
- **Node** opens the [development console](http://127.0.0.1:5173/#/demo).
  For `corepack pnpm dev`, check that the API on port 8787 and Vite on 5173
  both started.

If Compose fails to start, run `docker compose logs --tail 50 actionproxy`
from the checkout. Inspect logs locally and remove sensitive data before
sharing. If Compose rejects `--wait`, update Docker Compose or run
`docker compose up --build` in the foreground and open the console when
the server is ready. Leave that terminal open.

## Corepack or pnpm reports an unsupported Node release

This checkout needs Node.js 24.23.0 or a later 24.x release. The
[v0.1.1 release](OSS_TEST_STATUS.md#current-release-status) supports
Node.js 22–24. A Docker Compose build supplies its own runtime.

If you already use nvm, run `nvm install` in the checkout to select the
version in `.nvmrc`. Other version managers can use `.node-version`.
Check both tools in the same shell before retrying.

```bash
node --version
corepack pnpm --version
```

If Corepack fails with `ERR_VM_DYNAMIC_IMPORT_CALLBACK_MISSING`, the active
shell is usually still running an unsupported Node release with a pnpm 11
shim. Confirm that
`node --version` prints a supported release before retrying. After changing
Node versions, open a new shell if the old Corepack executable remains cached.

The root [package.json](../package.json) pins pnpm in `packageManager`.
If Corepack is missing, check your Node.js installation. Running
`corepack pnpm` directly avoids a global pnpm dependency.

## Port 8787 or 5173 is occupied

With Docker Compose, set a free host port. In a POSIX shell, run the
following from the repository root.

```bash
ACTIONPROXY_DOCKER_PORT=18787 docker compose up --build --detach --wait
```

Open [Quickstart on port 18787](http://127.0.0.1:18787/app#/demo).
Use the same port in the `--gateway` URL for the file runner. The
macOS launcher chooses a free loopback port automatically.

`corepack pnpm dev` starts the API on `127.0.0.1:8787` and Vite on
`127.0.0.1:5173`. Stop the process using the occupied port, or set an explicit
server port before starting the server-only command. The combined supervisor
stops both children when either cannot start.

## The demo changed after a rebuild

On first start, the default local, unauthenticated mock Compose service
copies the bundled policy to `/data/demo.policy.yaml`. Replacing the
container preserves this copy with the database. Rebuilding the image
leaves your edits intact. A custom policy path takes precedence.

Inspect the active policy and revision on the local demo with
`curl -fsSi http://127.0.0.1:8787/v1/policy`. Compare it with
[the bundled rules](../apps/server/src/policies/default.policy.yaml).
Use **Policy** to review and save the intended rules. To try the defaults
without disturbing existing records, start a separate project on a free port
from the checkout root.

```bash
ACTIONPROXY_DOCKER_PORT=18787 docker compose -p actionproxy-fresh up --build --detach --wait
```

Open [the separate demo](http://127.0.0.1:18787/app#/demo). Stop it with
`docker compose -p actionproxy-fresh down`. Reusing a project name reuses
its volume. Deleting the volume would erase approvals and audit history.

Saving a policy requires permission to replace the file in its parent
directory. Mount a writable directory for API edits. For an intentionally
read-only deployment, update the source policy and restart the gateway.

## A request timed out or the runner stopped

**Pause the runner.** A timeout or a 500 response can arrive after a
successful effect. If submission lost its response, repeat the original
request with the same `Idempotency-Key` against the same durable store.
Investigate a 409 conflict. Changing the key creates a new action.
Memory-mode retries cannot recover a previous process's state.

Use the tool call ID from the response, runner log or Approvals. For a
loopback demo run the following in Bash with curl and jq. Substitute your
call ID and port. Use your authenticated client in a protected deployment.

```bash
curl -fsS http://127.0.0.1:8787/v1/tool-calls/toolcall_REPLACE_ME | jq '.id, .toolName, .status'
curl -fsS http://127.0.0.1:8787/v1/tool-calls/toolcall_REPLACE_ME/execution-attempts | jq '.attempts | map(.state)'
curl -fsSG http://127.0.0.1:8787/v1/audit --data-urlencode toolCallId=toolcall_REPLACE_ME |
  jq '.events | map(.type)'
```

| Evidence | Next step |
| --- | --- |
| Pending approval and no attempt | Review the request. An expired approval requires a fresh proposal. |
| Blocked, rejected or failed before dispatch | Resolve the policy or preparation problem before proposing another action. |
| Reserved attempt | Check whether the original runner is active. A reservation alone does not confirm dispatch. Never take it over. |
| Dispatched, timed out, unknown outcome or lost consume response | Look up the operation in the provider using its stable ID. Keep the grant and call IDs. Avoid a second invocation. |
| Provider confirms a result but reporting failed | Retry only the same outcome report for the consumed grant. Investigate conflicting reports. |
| Succeeded attempt | Reuse the known outcome. Check the receipt and audit history for missing evidence. |

If the records disagree or an audit write failed, keep the runner paused,
preserve the database and logs, and reconcile them with the provider.
A valid chain can still be missing events that never reached storage.
See [storage limits](STORAGE.md#concurrency-contract).

## SQLite cannot start

Source development requires the `sqlite3` command-line tool when
`ACTIONPROXY_STORAGE=sqlite`. The Community Docker image already includes it.
Confirm the configured data directory is writable and that another migration
process has not exceeded the bounded startup-lock timeout.

## An MCP tool is missing

If the host stalls during initialization, check the
[wrapper version](ADOPTING.md#mcp-consumer-path). The 0.1.1 npm wrapper
expects legacy `Content-Length` headers. For newline-only hosts use the
source build from this checkout.

To check the bundled example after installing dependencies, run the
following from the repository root. Discovery executes the configured
child command with your permissions. Review the configuration first.

```bash
corepack pnpm --filter @actionproxy/mcp-wrapper build &&
node packages/mcp-wrapper/dist/index.js doctor \
  --config examples/mcp-demo/actionproxy.mcp.yaml --discover --json
```

Discovery checks the tool catalog. Run the [MCP demo](../examples/mcp-demo/README.md)
to exercise approval, denial and dispatch.

## `tunnel-client` is missing or incompatible

The ChatGPT integration remains experimental. The v0.1.1 wrapper cannot
handle newline-only hosts. [Live tunnel validation](OSS_TEST_STATUS.md#current-release-status)
is still open.

The ChatGPT journey offers `I` only when an interactive user explicitly chooses
the ActionProxy-reviewed convenience install. You can inspect or invoke the
same scoped operation directly:

```bash
./actionproxy tunnel-client status
./actionproxy tunnel-client install
./actionproxy tunnel-client remove
```

Each command accepts `--json`. Install selects the official OpenAI `v0.0.10`
asset for this Mac, verifies it against ActionProxy's checked-in SHA-256, and
places it at `.actionproxy/bin/tunnel-client` without `sudo`, a `PATH` change,
or a Gatekeeper/quarantine change. The upstream binary is ad-hoc signed, not
Developer ID-signed or notarized; the digest is ActionProxy's review anchor, not
an Apple-verification claim. The optional downloaded binary is outside the
repository SBOM.

If the network is unavailable, a previously receipt-verified compatible local
install is reused. Otherwise follow the manual official-release and checksum
procedure in the [Secure MCP Tunnel example](../examples/chatgpt-tunnel/README.md),
then rerun the journey. A manually placed file remains user-owned.

Removal is intentionally conservative: it refuses while a First Run launcher is
active and removes only the unchanged checkout-local client bound to
ActionProxy's install receipt. It refuses modified or manually placed files and
never touches `TUNNEL_CLIENT_BIN` or a client on `PATH`. `stop` and `reset`
retain the client. The following diagnostics write no ActionProxy state and
never download software or start Docker; ChatGPT diagnostics may execute the
selected client's help/version probes:

```bash
./actionproxy doctor --chatgpt
./actionproxy doctor --chatgpt --json
```

## The Secure MCP Tunnel is not visible in ChatGPT

Treat Platform tunnel access and ChatGPT workspace access as separate checks.
The external instructions below were reviewed on **2026-08-03**:

1. Confirm that the target ChatGPT workspace allows developer mode using
   OpenAI's canonical [developer-mode guidance](https://help.openai.com/en/articles/12584461-developer-mode-apps-and-full-mcp-connectors-in-chatgpt-beta).
2. Confirm that the Platform organization owner or RBAC administrator granted
   you Tunnels **Read** + **Use**. Creating or editing the tunnel additionally
   requires **Manage**.
3. In [Platform tunnel settings](https://platform.openai.com/settings/organization/tunnels),
   confirm that the tunnel is associated with the target ChatGPT workspace. A
   Platform organization association alone does not make it appear in a
   different ChatGPT workspace.
4. Keep the launcher running, then open
   [ChatGPT app settings](https://chatgpt.com/plugins) in that workspace and
   create the developer-mode app described by OpenAI's current UI.

If discovery or tool calls fail after the tunnel appears, rerun:

```bash
./actionproxy doctor --chatgpt
```

Then confirm the launcher terminal is still connected. See the complete
[Secure MCP Tunnel example](../examples/chatgpt-tunnel/README.md) and OpenAI's
[Secure MCP Tunnel guide](https://developers.openai.com/api/docs/guides/secure-mcp-tunnels).

## An approval notification was not delivered

The pending approval should still be visible in the web console. Inspect the
audit log for the channel delivery error, correct the deployment-managed
configuration, and use the channel test action before retrying a real flow.
