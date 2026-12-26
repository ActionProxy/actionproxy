# Test three mock tools through MCP

The [test host](run-smoke-test.mjs) starts the ActionProxy stdio wrapper.
The wrapper checks each tool call with the gateway before forwarding it
to the [mock server](server.mjs). The [gateway policy](../../apps/server/src/policies/default.policy.yaml)
decides which calls need review. The [wrapper configuration](actionproxy.mcp.yaml)
describes how to start the server.

**To review the email yourself**, follow the
[manual walkthrough](../../packages/mcp-wrapper/README.md#try-the-three-mock-tools).
No AI model or provider account is required.

## Run the automated check

**This test approves the mock email automatically.** Use an isolated local
gateway with no other requests or credentials. Keep it on loopback. Local
development grants implicit admin access. Review the configuration and
mock server before running them.

Use Node.js 24.23.0 or a later 24.x release and Corepack. Run both commands
from this checkout's root.

**Terminal 1 · Start the gateway.** Stop any other demo on port 8787 first.
Proxy mode disables the gateway's own tool execution.

```bash
corepack pnpm install --frozen-lockfile &&
corepack pnpm dev:proxy
```

**Terminal 2 · Run the test** once the gateway is ready. This command
builds the wrapper and starts the mock server through it.

```bash
corepack pnpm demo:mcp
```

Look for `MCP proxy demo passed.` The test checks the audit evidence for
all three calls.

- `docs.search` returns the mock refund policy without review.
- `gmail.send_email` waits for approval. After approval, the wrapper
  consumes one grant and forwards the email once. No real email is sent.
- `dangerous.delete_customer` is denied without a grant or dispatch.

Stop the gateway with Ctrl+C. To run the same tools from an existing
client, see the [host setup guide](../mcp-hosts/README.md).
