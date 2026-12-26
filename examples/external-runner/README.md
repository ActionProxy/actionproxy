# Review an email from a JavaScript runner

The [runner](run-external-action.mjs) calls a fake mailer after ActionProxy
approves the exact message and the SDK consumes its grant. No email leaves
your machine.

**Want a real local effect?** With the local demo running, use the
[file runner in this checkout](../../README.md#try-a-real-file-write).
The tagged v0.1.1 release needs the [standalone download](approved-file/README.md).

## Run the simulated mailer

Use this checkout with Node.js 24.23.0 or a later 24.x release and Corepack.
Stop any other demo on ports 8787 and 5173. Run all commands from the
repository root. The development gateway grants implicit admin access.
Keep it on loopback and use only sample data.

**Terminal 1 · Start the gateway** with local tool execution disabled.

```bash
corepack pnpm install --frozen-lockfile &&
corepack pnpm dev:proxy
```

**Terminal 2 · Start the console.**

```bash
corepack pnpm dev:web
```

**Terminal 3 · Build the SDK and start the runner.** Wait for both
services to start first.

```bash
corepack pnpm --filter @actionproxy/sdk-js build &&
node examples/external-runner/run-external-action.mjs
```

1. Open [Approvals](http://127.0.0.1:5173/#/approvals). Select
   `gmail.send_email` and check the message to `customer@example.com`
   with subject **ActionProxy external runner demo**.
2. Choose **Approve exact proposal** within two minutes. Only then should
   the runner print `Consumed grant`, followed by `finalStatus` of
   `executed` and a `fake-mailer` result.
3. Paste the printed `toolCallId` into [Audit](http://127.0.0.1:5173/#/audit).
   Check for one grant consumption and one execution. Stop the gateway
   and console with Ctrl+C when finished.

If the wait expires, inspect the pending proposal before starting another
run. Reject any unwanted request. A missing report can follow a successful
callback. See [SDK recovery](../../packages/sdk-js/README.md#recovery-in-this-source-checkout)
and [how to connect your own function](../../packages/sdk-js/README.md#connect-your-function).
