# Review a framework tool call

Put the approval check in the function that would perform the action.
Keep credentials in that function's trusted process. Remove any direct
registration of the same downstream tool that would let an agent bypass it.

For a runnable example, try the [simulated mailer](../external-runner/README.md).
The TypeScript below shows how to adapt that pattern to your own application.
It uses no framework dependency and sends no email.

## Start the gateway and console

After [installing dependencies](../../CONTRIBUTING.md#development-setup),
stop other local demos. Start the gateway with local execution disabled.

```bash
corepack pnpm dev:proxy
```

In a second terminal, start the console.

```bash
corepack pnpm dev:web
```

## Wrap the callback

In your TypeScript project, [install the SDK](../../docs/ADOPTING.md#javascript-consumer-path)
and copy [proxy-runner.ts](proxy-runner.ts) beside your tool module.
Use the source build to test the [current SDK recovery behavior](../../packages/sdk-js/README.md#recovery-in-this-source-checkout).

The helper calls `runExternalAction`. The SDK submits the proposal, waits
for authorization and consumes the grant before passing the reviewed input
to your callback. It reports the outcome to the gateway. The helper returns
only the action ID and status to the framework.

```ts
import { ActionProxyClient } from '@actionproxy/sdk-js';
import { randomUUID } from 'node:crypto';
import { authorizeAndRunExternalTool } from './proxy-runner';

const client = new ActionProxyClient({ baseUrl: 'http://127.0.0.1:8787' });
type Email = { to: string; subject: string; body: string };

async function reviewEmail(input: Email, operationId: string) {
  try {
    return await authorizeAndRunExternalTool({
      client,
      agentId: 'support-agent',
      requestedBy: 'agent@example.com',
      toolName: 'gmail.send_email',
      idempotencyKey: operationId,
      reason: 'Send customer response',
      input,
      execute: async (approved) => {
        if (approved.to !== 'customer@example.com') {
          throw new Error('Unexpected demo recipient');
        }
        console.log('Simulated send');
      },
    });
  } catch {
    // Keep SDK errors and provider data out of the model's transcript.
    return { status: 'check_required' };
  }
}

const email = {
  to: 'customer@example.com',
  subject: 'Refund update',
  body: 'Your request is ready for review.',
};
console.log(await reviewEmail(email, randomUUID()));
```

Open [Approvals](http://127.0.0.1:5173/#/approvals) within two minutes.
Check the pending email. The callback should be silent until you approve,
then print **Simulated send** once. Run a new simulation and reject it.
The callback stays silent.

## Connect a framework

These are integration points for an existing application. Use your
framework's input schema and supply the operation ID from trusted application
state. Give each new action its own ID and persist it before submission.
A resumed action must keep its existing ID.

| Framework | Where to call `reviewEmail(input, operationId)` |
| --- | --- |
| LangGraph | Inside the tool function invoked by the graph. Store the operation ID before an interrupt or resume. |
| Mastra | Inside the tool or workflow step that owns the send. |
| Vercel AI SDK | Inside the tool's `execute` callback, including when using `needsApproval`. |
| OpenAI Agents SDK | Inside the function tool's `execute` callback. |

For a real tool, validate the approved input against the downstream schema
and use that input for the effect. Keep the original proposal, raw results
and provider errors out of model responses. Disable automatic retries.
An exception can follow a successful send, and a timeout can leave a
proposal pending. On `check_required`, stop and inspect the action in the
console and the downstream system before considering another attempt.

If an MCP server already owns the tool, use the [MCP wrapper demo](../mcp-demo/README.md)
and [host configuration guide](../mcp-hosts/README.md). Register only the
wrapper with the host.
