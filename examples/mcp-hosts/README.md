# Use ActionProxy with Codex, Claude Code or another MCP host

Codex uses ActionProxy as an MCP server. Claude Code and other stdio hosts
can use the same setup. Your host starts the wrapper as `actionproxy-demo`.
The wrapper asks the gateway to authorize each call.
Only the wrapper starts the [mock server](../mcp-demo/server.mjs).
The server can search sample text, simulate an email and simulate a deletion.
It has no provider credentials.

**Use the source wrapper for newline-delimited hosts.** The released
v0.1.1 wrapper expects `Content-Length` headers from the host and can
stall during initialization. See [framing settings](../../packages/mcp-wrapper/README.md#config).

## Start the gateway and print your configuration

Use this checkout with Node.js 24.23.0 or a later 24.x release and Corepack.
Run all commands from the repository root. The local gateway grants
implicit admin access. Keep it on loopback and use only sample data.

If you just ran the [manual walkthrough](../../packages/mcp-wrapper/README.md#try-the-three-mock-tools),
leave the gateway and console running and skip to terminal 3.

**Terminal 1 · Start the gateway.** Stop any other demo on ports 8787
and 5173 before starting.

```bash
corepack pnpm install --frozen-lockfile &&
corepack pnpm dev:proxy
```

**Terminal 2 · Start the review console.**

```bash
corepack pnpm dev:web
```

**Terminal 3 · Build the wrapper and print host commands.** The
[printer](print-host-configs.mjs) uses absolute paths from your checkout.
It makes no changes to your host.

```bash
corepack pnpm demo:mcp:hosts
```

Review the [configuration](../mcp-demo/actionproxy.mcp.yaml) and server.
Run the printed static `doctor` command to inspect the settings without
starting a child. Optional [discovery](../../packages/mcp-wrapper/README.md#check-configuration-before-discovery)
runs the configured commands with your OS permissions. A child can act at
startup. Neither check contacts the gateway or proves that policy is enforced.

## Register one wrapper

Use the printed command or settings for your host. The linked templates
contain a `<repo>` placeholder. Replace it with the checkout's absolute
path if you use a template. Keep machine-specific paths out of shared files.

- **Codex** accepts the printed `codex mcp add` command or the
  [TOML template](codex.config.toml.example).
  Use project settings only in a trusted checkout.
- **Claude Code** accepts the printed `claude mcp add` command or the
  [project configuration](claude.mcp.json.example). Review any prompt to
  enable the server in the interactive session.
- **Other stdio hosts** can use the printed `node` command and argument
  list. See the [JSON template](generic.mcp.json.example).

In Codex or Claude Code, use `/mcp` to check that `actionproxy-demo` is
connected. Remove any direct entry for the downstream server. Check for
equivalent shell commands, credentials, network access and native tools.
Those routes can bypass the gateway.

## Try the demo

Ask your host to list the tools on `actionproxy-demo`. Expect three.
Use only that server for these calls.

1. Ask it to call `docs.search` with the query `refund policy`. The mock
   should return the policy without a review.
2. Ask it to call `gmail.send_email` with the following sample input.

   ```json
   {
     "to": "customer@example.com",
     "subject": "Refund update",
     "body": "Your request is ready."
   }
   ```

3. Open [Approvals](http://127.0.0.1:5173/#/approvals) and match the email
   to the sample. Choose **Approve exact proposal** within two minutes.
   The host should receive the mock email result. No email is sent.
4. Ask the host to call `dangerous.delete_customer` on `actionproxy-demo` with
   `customerId` set to `cus_123`. The gateway should block the call.
5. In [Audit](http://127.0.0.1:5173/#/audit), verify one grant consumption
   for the email and none for the deletion. If a host refused a request
   before submission, there will be no gateway decision for it.

Disconnect the demo entry in your host and stop the gateway and console
with Ctrl+C when finished. See the [session and result evidence](../../packages/mcp-wrapper/README.md#session-and-result-evidence)
before reusing a wrapper across conversations.
