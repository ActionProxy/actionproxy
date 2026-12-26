# Run a scripted support agent

The [demo agent](demo-agent.mjs) submits three requests to the local gateway.
The gateway runs the mock tools. No model, provider account or API key is
required.

## Start the demo

Use this checkout with Node.js 24.23.0 or a later 24.x release and Corepack.
Run commands from the repository root. The development gateway gives local
callers admin access. Keep it on loopback and use sample data.

**Terminal 1 · Start the gateway and console.** If `corepack pnpm dev` is
already running, skip this step. Otherwise stop any other demo on ports
8787 and 5173 first.

```bash
corepack pnpm install --frozen-lockfile &&
corepack pnpm dev
```

**Terminal 2 · Run the agent.** Wait for the gateway and console to start.

```bash
node examples/demo-agent/demo-agent.mjs
```

The script prints the result of each proposal and exits. It leaves the
email pending while it tries the deletion.

| Tool | Expected status |
| --- | --- |
| `docs.search` | `executed` |
| `gmail.send_email` | `pending_approval` |
| `dangerous.delete_customer` | `blocked` |

## Review the email

1. Open [Approvals](http://127.0.0.1:5173/#/approvals) and select the email.
   Expand **Technical details and integrity evidence**. Match **Approval**
   to the ID printed by the script.
2. Check the recipient `customer@example.com`, subject **Refund policy update**
   and message. Choose **Approve exact proposal** to run the mock once.
   To stop the send, choose **Reject**, enter a reason and confirm.
3. Search [Audit](http://127.0.0.1:5173/#/audit) for the email's **Tool call**
   ID. Check that the result matches your decision. No real email is sent.

Stop the gateway and console with Ctrl+C. To target another local demo,
set `ACTIONPROXY_BASE_URL` to its loopback URL before running the script.
Use that demo's console for review.
