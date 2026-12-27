# ActionProxy JavaScript SDK

Put `runExternalAction` around a function your application already owns.
ActionProxy evaluates the proposal. The SDK waits for authorization, consumes
the single-use grant and passes the **approved input** to your function.
The credential stays with your runner.

| Use | When |
| --- | --- |
| [`runExternalAction`](#govern-one-downstream-effect) | This process owns the downstream call. |
| [`gatedTool`](#submit-without-executing) | An agent loop needs to submit a proposal and inspect the decision. |
| [`ActionProxyClient`](#inspect-a-call) | A worker needs to save the action ID, poll later or reconcile a result. |

## Install

This client needs a separate gateway. For the example, use a clean ActionProxy
source checkout with Node.js 24.23.0 or a later 24.x release and Corepack.
Stop any demo using port 8787. In one terminal at the checkout root, run

```bash
corepack pnpm install --frozen-lockfile &&
corepack pnpm dev:proxy
```

In another terminal at the same root, start the review console.

```bash
corepack pnpm dev:web
```

Keep both running on loopback. Local development grants implicit administrator
access. Use synthetic data on a trusted machine.

In your **application** directory, check the released client. Verify its
repository, version, integrity and provenance. If the lookup fails, stop and
check the registry and exact package name.

```bash
npm view @actionproxy/sdk-js@0.1.1 version dist.integrity repository.url dist.attestations
```

```bash
npm install --save-exact @actionproxy/sdk-js@0.1.1
```

The npm release supports Node 22–24. To test the newer recovery behavior,
use a [source tarball](#source-tarball-fallback) instead. Both packages can
report the same version.

## Govern one downstream effect

Save this as `review.mjs` in your application. The callback counts simulated
sends. No mail account or provider is involved.

```js
import { randomUUID } from "node:crypto";
import { ActionProxyClient, runExternalAction } from "@actionproxy/sdk-js";

const client = new ActionProxyClient({ baseUrl: "http://127.0.0.1:8787" });
let calls = 0;

try {
  const { toolCall } = await runExternalAction({
    client,
    toolName: "gmail.send_email",
    input: {
      to: "customer@example.com",
      subject: "Shipment update",
      body: "Your replacement ships on Monday.",
    },
    requestedBy: "local-developer",
    agentId: "support-demo",
    reason: "Review the replacement shipment notice.",
    idempotencyKey: randomUUID(), // Each demo run is a new proposal.
    wait: { timeoutMs: 5 * 60_000 },
    execute: async (approvedInput) => {
      calls += 1;
      return { simulated: true, recipient: approvedInput.to };
    },
  });
  console.log(toolCall.id, toolCall.status);
} catch (error) {
  const status = error.toolCall?.status;
  console.error(status === "rejected" || status === "blocked" ? status : error.message);
  process.exitCode = 1;
} finally {
  console.log("Callback calls:", calls);
}
```

```bash
node review.mjs
```

1. Open [Approvals](http://127.0.0.1:5173/#/approvals). The process waits
   while the email is pending. Verify the recipient, subject and message.
2. Choose **Reject**, enter a reason and choose **Confirm rejection**.
   Expect `rejected`, `Callback calls: 0`
   and a nonzero exit.
3. Run `node review.mjs` again. Choose **Approve exact proposal** for the
   new request. Expect the action ID, `executed` and `Callback calls: 1`.
   Search [Audit](http://127.0.0.1:5173/#/audit) for that ID and compare
   the grant consumption with the reported result.

Stop each development process with Ctrl+C when finished.

### Connect your function

Move the original provider call inside `execute`. Validate the final input,
including any approved edits, and use that argument throughout. Closing over
the original draft could send a message the reviewer changed. Keep tool names,
provider credentials and routing under the runner's control. Remove any
direct path the agent has to the provider.

The helper sends the callback result to the gateway. Return a small JSON
object, such as a provider operation ID. If validation or delivery throws,
the SDK reports the error message. Catch both inside `execute` and throw
a fixed message to keep provider responses and customer data private.

For real work, **persist a key per logical action before submitting**. Supply
that key as `idempotencyKey`. It travels in the `Idempotency-Key` header.
An exact replay returns the stored action. A changed request with the same
key conflicts. A new key can create another effect. Use your provider's own
idempotency support too.

## Submit without executing

`gatedTool` is a submission helper. Its optional `execute` field is never
invoked. Use this pattern when another trusted worker handles the grant.
This TypeScript fragment assumes the `client` above.

```ts
import { gatedTool } from "@actionproxy/sdk-js";

const search = gatedTool<{ query: string }>({
  client,
  toolName: "docs.search",
  requestedBy: "local-developer",
  agentId: "support-demo",
  reason: "Find the replacement policy.",
  metadata: { actionproxyExecution: "external" },
});

for (const query of ["replacement policy", "shipping times"]) {
  const proposal = await search({ query });
  console.log(proposal.id, proposal.status, proposal.approval?.id);
}
```

The agent sees proposal status. Even `authorized` still requires the worker
to consume the exact grant before dispatch. Caller-provided `requestedBy`,
`agentId` and metadata do not authenticate a principal.

## Inspect a call

For durable jobs, use `client.submitToolCall` with
`action.executionMode: "external_grant"` and save the returned `id` before
waiting. A timeout stops the wait and leaves the proposal in the gateway.

| Question | Client method |
| --- | --- |
| What did policy decide? | `getDecisionTrace(id)` |
| Has a reviewer decided? | `getToolCall(id)` or `waitForToolCall(id, options)` |
| Did a runner reserve or attempt execution? | `listExecutionAttempts(id)` |
| Which events belong to the action? | `listAuditEvents({ toolCallId: id })` |
| Is a follow-up available? | `getRemediationPlan(id)` |

Grant consumption binds the tool, call ID, final input and policy. A failure
at this step means **stop before dispatch**. For an explicit implementation,
see the [file runner](https://actionproxy.com/quickstart/#first-real-tool).
A remediation submitted with `submitRemediation(id)` is a new proposal subject
to policy and review.

### Recovery in this source checkout

A callback can succeed even if its success report fails. If the callback
throws, the helper attempts to report `unknown_outcome`. Neither case is
automatically retried. Compare gateway attempts with downstream records
before any further action. The following details apply to the source build.

- `ActionProxyWaitTimeoutError` includes `toolCallId` and the last observed
  status when available. The default 30-second wait includes status reads.
- `ActionProxyReplayError` extends `ActionProxyExternalActionError`. A
  completed same-key replay skips the callback. Inspect `toolCall` and the
  optional `storedResult`, which may be redacted.
- If the grant consumption response is lost, the callback stays idle.
  `ActionProxyExternalActionError` includes the action and grant IDs in
  its message, the authorized `toolCall` and the original `causeError`.
  Check `client.listExecutionAttempts(error.toolCall.id)` before retrying.
  Explicit gateway rejections such as HTTP 409 raise `ActionProxyApiError`.
- After dispatch, `ActionProxyExternalActionError.execution` includes
  `grantId`, `downstreamStatus` and `reportConfirmed`. If both operations
  failed, `causeError` holds the callback error and `execution.reportingError`
  holds the reporting error.
- A custom client must return the complete consumed grant with both its
  consumption and outcome responses. The runner checks the action, tool,
  input and policy hashes, timestamps and any receipt IDs and hashes before
  confirming the outcome.
- With `gatedTool` polling enabled, a previous pending approval is preserved
  as `submittedApproval` after the call leaves the pending state.

## Source-tarball fallback

From the reviewed ActionProxy checkout after the frozen install, pack the
SDK. The package builds during packing.

```bash
corepack pnpm --filter @actionproxy/sdk-js pack --out actionproxy-sdk-js-0.1.1.tgz
```

From your application directory, substitute the actual checkout path.

```bash
npm install /absolute/path/to/actionproxy/actionproxy-sdk-js-0.1.1.tgz
```

Record the source revision and archive digest. A local path needs an
equivalent artifact on every machine that installs the application.

## Support and security

[Adoption guide](https://github.com/ActionProxy/actionproxy/blob/main/docs/ADOPTING.md)
· [Release API](https://actionproxy.com/openapi/actionproxy.openapi.json)
· [GitHub Issues](https://github.com/ActionProxy/actionproxy/issues)

Report suspected vulnerabilities through the
[security policy](https://github.com/ActionProxy/actionproxy/security/policy).
Keep credentials and sensitive evidence out of public issues.
