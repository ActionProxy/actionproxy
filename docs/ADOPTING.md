# Add ActionProxy to an existing project

Find the line that actually sends the email, writes the file or calls the
API. That is where you need an execution check. The agent can propose a
call. Your trusted runner keeps the credentials and uses a single-use grant
for the exact input a person or policy approved.

| Who owns the tool today? | Start here | First thing to verify |
| --- | --- | --- |
| Your JavaScript or TypeScript application | [JavaScript consumer path](#javascript-consumer-path) | Reject a message and see zero callbacks. |
| A local MCP server | [MCP consumer path](#mcp-consumer-path) | A read passes, a send waits and a deletion is blocked. |
| A worker in another language | [HTTP consumer path](#http-consumer-path) | The pending action has no execution attempt. |

**Still exploring?** Leave the [local demo](../README.md#first-run) running
and [write one temporary file](../README.md#try-a-real-file-write). Check
the path before approval, then open the file after the runner reports success.
The example is included in this checkout. For v0.1.1, use the
[standalone download](https://actionproxy.com/quickstart/#first-real-tool).

The Compose demo keeps its policy in `/data/demo.policy.yaml`. Review
[the active policy](TROUBLESHOOTING.md#the-demo-changed-after-a-rebuild)
if a previous run changed it.

## Choose the code you will run

ActionProxy is an Apache-2.0 developer preview. The SDK and MCP wrapper 0.1.1
are published to npm with verified provenance. ActionProxy does not publish a
registry container image. Build the gateway from source in a separate checkout.

| Source | Node.js for local development | Compatibility |
| --- | --- | --- |
| [Community v0.1.1](https://github.com/ActionProxy/actionproxy/releases/tag/v0.1.1) and its npm packages | 22–24 | The wrapper requires legacy `Content-Length` headers from the host. |
| This checkout and its [starters](#generate-a-safe-starter) | 24.23.0 or a later 24.x release | The wrapper also accepts newline-delimited messages. The SDK includes [additional recovery details](../packages/sdk-js/README.md#recovery-in-this-source-checkout). |

The source packages still report `0.1.1`. Record the source revision and
archive digest when building locally. For registry installs, verify the
exact name, version, repository, integrity and provenance first. If you
need both packages, check that both exact records resolve from npm.
Do not automatically substitute a similarly named package or an unpinned
version if a lookup fails.

### Install a released package

Verify both release records. Check that the version is `0.1.1`, the repository
is [ActionProxy/actionproxy](https://github.com/ActionProxy/actionproxy) and
each record includes integrity and provenance metadata.

```bash
npm view @actionproxy/sdk-js@0.1.1 version dist.integrity repository.url dist.attestations
npm view @actionproxy/mcp-wrapper@0.1.1 version dist.integrity repository.url dist.attestations
```

From your application directory, install **one** package. For JavaScript or TypeScript, run

```bash
npm install --save-exact @actionproxy/sdk-js@0.1.1
```

For an MCP host that supports `Content-Length` framing, run

```bash
npm install --save-exact @actionproxy/mcp-wrapper@0.1.1
```

## JavaScript consumer path

Run the [SDK example](../packages/sdk-js/README.md#install) in your own
application. It starts with a simulated `gmail.send_email` under the
[default policy](../apps/server/src/policies/default.policy.yaml). Reject
one proposal and approve a new one. Compare the callback counts with the
two action histories in Audit.

### Adapt the example to a customer update

Suppose your worker already calls `mailer.send(update)`. Move that call
inside `runExternalAction` and remove the direct registration from the agent.
Use a **fake mailer** until [the deployment checks](#completion-contract)
pass. Here `job` is your saved request. The application assigns its ID
before submitting and stores the exact draft with it.

```ts
import { runExternalAction } from "@actionproxy/sdk-js";

// In your worker, with the client from the SDK example
const { toolCall } = await runExternalAction({
  client,
  toolName: "customer.send_update",
  input: job.update,
  agentId: "support-agent",
  requestedBy: job.requester,
  reason: "Notify the customer about a replacement shipment.",
  idempotencyKey: job.id,
  wait: { timeoutMs: 5 * 60_000 },
  execute: async (approvedInput) => {
    try {
      const update = validateCustomerUpdate(approvedInput, job.customerId);
      const sent = await mailer.send(update);
      return { messageId: sent.id };
    } catch {
      // The SDK reports the thrown message to the gateway.
      throw new Error("Customer update unconfirmed. Check delivery before retrying.");
    }
  },
});
```

Implement `validateCustomerUpdate` in your runner. Check the recipient
against the customer record, bound message sizes and reject unexpected
fields. Reviewers may edit a proposal. Use the final input and never merge
the original draft back in. Return only the operation ID. The fixed error
message keeps validation details and provider responses out of the report.

### Set the rule explicitly

The default policy requires review for unknown tools. To make this
particular rule explicit, start from a copy of the default policy and
add the following entry **under the existing `tools` mapping**. Keep the
default and destructive-tool rules intact.

```yaml
customer.send_update:
  approval: required
  risk: external_communication
  reason: A human must review customer-visible messages.
  externalExecution:
    grantTtlSeconds: 300
    requireGrantConsumption: true
```

Restart the development gateway from the checkout root with the path to
your copy. The grant lifetime begins when the grant is issued. The wait
timeout in the worker limits how long it polls.

```bash
ACTIONPROXY_POLICY_PATH=/absolute/path/to/policy.yaml corepack pnpm dev:proxy
```

Check the selected rule with `client.getDecisionTrace(toolCall.id)`.
By default, `dev:proxy` grants implicit administrator access on loopback.
A policy file cannot authenticate callers or separate reviewers from
runners. Review [the deployment controls](../SECURITY.md#trust-boundaries)
before using real credentials or exposing the gateway.

## MCP consumer path

Keep the tool and its credentials in the downstream server. Have your host
launch **only** the [stdio wrapper](../packages/mcp-wrapper/README.md).
Registering the original server alongside it gives the agent a direct route
around the review.

1. Run the [local MCP walkthrough](../packages/mcp-wrapper/README.md#try-the-three-mock-tools)
   with the supplied mock server. Choose the source wrapper for standard
   newline-delimited hosts.
2. Replace the mock command with your reviewed server. Check working
   directory, framing and environment access before enabling discovery.
3. Verify the same three policy outcomes from your actual host. A successful
   doctor report proves configuration or discovery only. Confirm the
   execution attempts and audit records in the gateway.

See [host configurations](../examples/mcp-hosts/README.md) and the
[optional Google Workspace example](../examples/google-workspace-mcp-demo/README.md).
The latter uses a third-party OAuth-enabled server and can affect real mail.
Keep it separate from the local proof.

## HTTP consumer path

Start with the [curl walkthrough](../examples/local-curl-demo/README.md)
for gateway-owned mocks. For an external worker, implement the following
sequence against the [HTTP API](API_SPEC.md). The
[file runner](../examples/external-runner/approved-file/approved-file.mjs)
shows the same steps with a real local write.

| Request | Runner responsibility |
| --- | --- |
| `POST /v1/tool-calls` | Set `action.executionMode` to `external_grant`. Send a persisted `Idempotency-Key` and save the returned action ID. |
| `GET /v1/tool-calls/:id` | Wait while pending. Continue only for `authorized` with a grant. Stop on any other final state. |
| `POST /v1/execution-grants/:id/consume` | Use the grant ID in the URL. Send `toolCallId`, `toolName`, final `input` and `policyVersionHash`. Require confirmed success before dispatch. |
| Your downstream call | Run once with the validated, approved input. Keep the provider credential out of ActionProxy. |
| `POST /v1/execution-grants/:id/outcome` | Report the outcome for that same grant. Use `unknown_outcome` if the effect may have happened. |

**If a response is lost, stop.** Compare `GET /v1/tool-calls/:id/execution-attempts`
and `GET /v1/audit?toolCallId=…` with the downstream record. A timeout,
disconnect or failed report can follow a successful write. Never repeat
the effect just to obtain a successful report.

## Generate a safe starter

On macOS with Docker Desktop, use the launcher from this checkout for an
isolated exercise inside your application. This path uses the launcher's
own Docker project and assigned loopback port. A separate Compose or
development server does not satisfy its status check.

From your application directory, substitute the path to your reviewed
ActionProxy checkout. Choose `sdk`, `mcp` or `http`.

```bash
/absolute/path/to/actionproxy/actionproxy integrate --mode sdk
```

**Inspect the generated files before running them.** Check the path in
`actionproxy-source.json` and verify the checkout's origin, revision and
local changes. The helper runs the launcher from that path. For SDK and MCP,
the package preparer checks manifest names and versions and runs pnpm in
that checkout. It cannot verify the repository origin or pin a revision.

Follow the printed commands. For the SDK, they look like this when the
launcher has no running gateway.

```bash
cd actionproxy-sdk-integration &&
node run-with-live-gateway.mjs --start &&
node prepare-local-package.mjs &&
npm install &&
node run-with-live-gateway.mjs npm run proof
```

Use `./actionproxy status` in the gateway checkout to find the console.
Open Approvals and approve the exact mock email. Expect one callback,
one attempt, `delivered: false` and a valid local audit chain. Use
`./actionproxy stop` in the checkout when finished. The SQLite volume
persists.

- **SDK and MCP** build a local tarball with Corepack and install it under
  the starter. MCP doctor starts the supplied child and verifies the three
  mock tools. A host still needs to exercise the calls.
- **HTTP** uses Node's built-in `fetch`. The proof checks a read, an email
  left pending, a denied deletion and local audit integrity. Reject the
  pending test proposal afterward.
- **All modes** create a new directory and refuse to overwrite one. Use
  `--output NAME` to choose another. The generated policy is an example.
  The local launcher keeps its bundled demo policy.

### Inspect what was generated

`--json` writes the same files and returns an `actionproxy.integration-starter.v1`
report with relative paths, SHA-256 digests, next commands and checks.
`actionproxy-integration.json` describes the package source, policy status
and schema paths. Keep `actionproxy-source.json` private. It contains the
absolute checkout path, is written with mode `0600` and is ignored by Git
along with `vendor/*.tgz` and `node_modules/`.

Before each run, `run-with-live-gateway.mjs` reads `./actionproxy status --json`,
checks that the gateway is healthy and loopback-only and passes its current
port to the child. A `gatewayBaseUrl` in the generation report is only a hint.

## Machine-readable contract map

| Contract | Check |
| --- | --- |
| [OpenAPI 3.1](../openapi/actionproxy.openapi.json) | `corepack pnpm openapi:check` |
| [Policy](../schemas/actionproxy.policy.v1.schema.json) and [wrapper](../schemas/actionproxy.mcp-wrapper.v1.schema.json) schemas | `corepack pnpm schemas:check` |
| [HTTP and SDK cases](../fixtures/contracts/http-sdk-conformance-v1.json) and [MCP cases](../fixtures/contracts/mcp-conformance-v1.json) | Server, SDK and wrapper tests |

Run `corepack pnpm contracts:validate` to validate OpenAPI and both schemas.
The schemas use JSON Schema draft 2020-12.
[Editor associations](../schemas/editor-associations.json) map common
filenames. Runtime validation also checks cross-field rules and credential
isolation. Regenerate contracts from source when they change.

## Isolated packed-consumer conformance

To package this checkout directly after a frozen install, run

```bash
corepack pnpm --filter @actionproxy/sdk-js pack --out actionproxy-sdk-js-0.1.1.tgz
```

Test both packed clients in a temporary consumer with

```bash
corepack pnpm --filter @actionproxy/mcp-wrapper exec vitest run src/package-artifacts.test.ts
```

This checks installed exports, type declarations, SDK outcomes and wrapper
discovery in isolation. See [test status](OSS_TEST_STATUS.md) for live
checks that remain open.

## Plan for interrupted requests

Persist the original proposal and idempotency key before submission. Carry
the gateway call ID into your runner's own log and give the downstream system
a stable operation ID if it supports one. Exercise a lost response after the
effect. Your recovery path should [inspect the stored attempt](TROUBLESHOOTING.md#a-request-timed-out-or-the-runner-stopped)
and reconcile the provider's result without issuing the effect again.

## Completion contract

Before connecting a real tool, verify each item on an isolated test system.

- [ ] The agent has no alternate registration, shell, credential or network
      path to the same effect.
- [ ] Authentication separates the runner and reviewer. The local demo
      grants implicit admin access. Review the [security model](SECURITY_MODEL.md)
      before moving beyond loopback.
- [ ] Allowed and approved calls run once after successful grant consumption.
      Pending, denied or rejected requests and requests cancelled before
      dispatch produce zero downstream calls.
- [ ] Approved edits reach the tool. Changed input after approval, expired
      grants, stale policy and duplicate consumption stop before dispatch.
- [ ] Cancellation or timeout after dispatch can leave the effect unknown.
      The runner checks downstream records before any retry and never
      retries an ambiguous outcome automatically.
- [ ] `GET /v1/audit/verify` passes. The action history includes the expected
      decision, approval, grant, attempt and outcome. The local chain alone
      cannot prove what happened at a provider.
- [ ] Secrets stay out of policy, prompts and logs. Stored input and results
      may include sensitive data even when the console redacts them.

## Prompt for a coding agent

Replace the bracketed fields and run in your application's repository.

```text
Read AGENTS.md and docs/ADOPTING.md in [reviewed ActionProxy checkout].
Find the existing dispatch point for [tool]. Choose one integration path
and explain which component holds the credentials. Start with a simulated
effect and use the documented contracts. Where supported, generate a starter
with integrate --mode [sdk|mcp|http] --json and report its file hashes.
Leave all human decisions to me. Never request or handle an OpenAI runtime key.
Remove direct bypasses. Require exact grant consumption before dispatch.
Test allow, pending, approval, rejection, denial and replay. Reconcile any
unknown outcome without retrying. Report changed files, evidence, remaining
deployment risks and any checks you could not complete.
```
