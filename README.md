# ActionProxy

**An open-source approval gateway for AI agent tool calls.** Route a call
through ActionProxy and a YAML policy decides whether it can run, needs
human review or must stop. Your application keeps its tools and credentials.

[Browser demo](https://actionproxy.com/) · [Run locally](#first-run) · [Integrate](docs/ADOPTING.md) · [Security model](docs/SECURITY_MODEL.md) · [Apache-2.0](LICENSE)

Here’s how the [default policy](apps/server/src/policies/default.policy.yaml)
handles three requests from a support agent investigating a delayed shipment.

- **Allow** · `docs.search` reads the refund policy immediately.
- **Review** · `gmail.send_email` waits for a person to check the recipient and message.
- **Deny** · `dangerous.delete_customer` never runs.

**Approving one email gives the agent no permission to send another.**
For external tools, your runner must consume a single-use grant before
acting. The grant expires and matches only the approved call. Change the
recipient and the grant no longer matches. ActionProxy records the decision,
execution attempt and reported outcome.

## First run

On GitHub, choose **Code → Download ZIP** and extract it, or clone the
repository. Open a terminal at the root of this checkout. For the tagged
v0.1.1 release, follow the [release quickstart](https://actionproxy.com/quickstart/).

Use Docker with Compose on a trusted machine. The demo runs three mock
tools without a model, account or API key. It sends no email. **Keep it on
loopback.** Anyone who can reach this demo has admin access.

```bash
docker compose up --build --detach --wait
```

The first build downloads an image and dependencies. Open
[Quickstart](http://127.0.0.1:8787/app#/demo) once the container is healthy.
[Startup help](docs/TROUBLESHOOTING.md)

<details>
<summary>Other ways to start · macOS launcher or Node.js without Docker</summary>

Run one of these alternatives from the repository root. Both require Node.js
24.23.0 or a later 24.x release for this checkout.

**macOS with Docker Desktop.** The launcher picks a free loopback port and
opens Quickstart. Use `./actionproxy status` to recover the URL and
`./actionproxy stop` when finished. The SQLite volume persists.

```bash
./actionproxy local
```

**Node.js with Corepack.** Start the gateway on port 8787 and open the
[development console](http://127.0.0.1:5173/#/demo). Stop both processes
with Ctrl+C. Tool calls reset on restart, but the local audit file persists.

```bash
corepack pnpm install --frozen-lockfile &&
corepack pnpm dev
```

</details>

1. Choose **Run guided proof**. Search completes and the email pauses.
2. Select **Review this approval**. Check the message to `customer@example.com`
   and choose **Approve exact proposal**.
3. Follow **Return now**. Look for one mock send, a blocked deletion and a
   verified audit chain. Open **Audit** to inspect each decision.

![Approval review showing the mock email recipient, subject and message before execution](docs/assets/actionproxy-approval-review.png)

### Try a real file write

Keep the gateway running. With Node.js 22–24 and npm, run this from the
repository root. The [file runner](examples/external-runner/approved-file/approved-file.mjs)
uses the released SDK and prints a temporary path before writing anything.
If you used the macOS launcher, first replace `8787` below with the port
from `./actionproxy status`.

```bash
cd examples/external-runner/approved-file &&
npm ci --ignore-scripts &&
node approved-file.mjs --gateway http://127.0.0.1:8787
```

1. With Compose or the macOS launcher, open the printed link. With Node, use
   the [development console](http://127.0.0.1:5173/#/approvals).
2. Select `local.write_note`. Expand **Technical details and integrity evidence**
   and match **Tool call** to the printed action ID. Check the filename and
   contents, then choose **Approve exact proposal**. Open the new Markdown file.
3. Run the last command again. Select the new proposal, choose **Reject**,
   enter a reason and choose **Confirm rejection**. The runner exits with
   code 2 and the second file never appears.

If the runner stops unexpectedly, [check the file and audit trail](examples/external-runner/approved-file/README.md#if-something-goes-wrong)
before trying again.

When finished with Compose, run `docker compose down` from the repository
root. The volume keeps the SQLite history and any policy edits. If the demo
behaves differently next time, [check the saved policy](docs/TROUBLESHOOTING.md#the-demo-changed-after-a-rebuild).

## Adopt in another project

Choose the point where your application actually calls the tool. Start with
a simulated effect and keep downstream credentials in the executor.

| Your application uses | Start here |
| --- | --- |
| JavaScript or TypeScript | Wrap the function with [`runExternalAction`](docs/ADOPTING.md#javascript-consumer-path). |
| An existing MCP server | Put the [stdio wrapper](docs/ADOPTING.md#mcp-consumer-path) between the host and server. |
| Another language or worker | Implement the [HTTP grant lifecycle](docs/ADOPTING.md#http-consumer-path) against [OpenAPI](openapi/actionproxy.openapi.json). |

The [adoption guide](docs/ADOPTING.md) covers package verification and
source-built starters. The gateway builds separately from source.
The [v0.1.1 release](docs/OSS_TEST_STATUS.md#current-release-status) and this
checkout differ. In particular, the released MCP wrapper requires
`Content-Length` framing. Use the source wrapper for newline-only hosts.

<details>
<summary>Verify and install a published npm package</summary>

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

</details>

## Security posture

ActionProxy Community is a developer preview. Review the
[threat model](docs/THREAT_MODEL.md) before using real data or tools.

- **Prevent bypass.** ActionProxy only governs calls routed through it. Remove
  direct access to downstream credentials, tools and alternate execution paths.
- **Protect the gateway.** The local demo grants implicit admin access. Keep
  it on loopback. Review [authentication and key management](SECURITY.md)
  before moving beyond the demo.
- **Reconcile uncertain outcomes.** A one-use grant limits reuse of that
  authorization. A failed report can still follow a successful write. Check
  the downstream system before retrying. See [recovering a call](docs/TROUBLESHOOTING.md#a-request-timed-out-or-the-runner-stopped).
- **Protect the evidence.** Stored inputs and results can contain raw data
  even when the UI redacts them. The audit chain checks local consistency.
  It has no independent anchor by default.

## Explore and contribute

- Read the [architecture](docs/ARCHITECTURE.md), [policy rules](docs/POLICY_SPEC.md)
  and [API reference](docs/API_SPEC.md).
- Check [Community capabilities](docs/COMMUNITY_CAPABILITIES.md),
  [examples](examples/README.md), [test coverage](docs/OSS_TEST_STATUS.md) or the
  [post-quantum authentication profile](docs/security/PQC_MIGRATION.md).
- See [first issues](docs/FIRST_ISSUES.md), [contributing](CONTRIBUTING.md),
  [code of conduct](CODE_OF_CONDUCT.md) and [support](SUPPORT.md).
  Coding agents should read [AGENTS.md](AGENTS.md).
- [Report vulnerabilities privately](SECURITY.md#reporting-a-vulnerability).
