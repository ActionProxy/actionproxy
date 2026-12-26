# Use ActionProxy with MCP or external runners

An external runner is the process that holds the credentials and calls
the tool. For an email, that might be your application's mailer or an MCP
server. ActionProxy checks the proposal and authorizes one exact call.
The runner must enforce the decision before sending.

| Where the tool runs | Start here |
| --- | --- |
| JavaScript or TypeScript | [Review a simulated email](../examples/external-runner/README.md) or [wrap your own function](../packages/sdk-js/README.md#connect-your-function). |
| A stdio MCP server | [Try the three mock tools](../packages/mcp-wrapper/README.md#try-the-three-mock-tools) and [register the wrapper with your host](../examples/mcp-hosts/README.md). |
| Another language or worker | [Implement the HTTP lifecycle](ADOPTING.md#http-consumer-path) against the [OpenAPI contract](../openapi/actionproxy.openapi.json). |

For a new project, the [starter generator](ADOPTING.md#generate-a-safe-starter)
creates local SDK, MCP or HTTP examples. Check the
[release differences](ADOPTING.md#choose-the-code-you-will-run) before
mixing a source checkout and npm packages.

## What the runner must enforce

1. **Propose the call.** Save the tool call ID. The gateway evaluates
   policy and records its decision. Wait while approval is pending. Stop on
   rejection or denial.
2. **Check the final input.** Reviewers can edit proposals. Validate the
   authorized input and use it for the downstream call. Never merge an
   earlier draft back into it.
3. **Consume the grant.** An `authorized` response gives the runner a
   single-use grant. Submit the grant ID, tool call ID, tool name, final
   input and policy hash. Wait for confirmation before calling the tool.
   Replays, expired grants and mismatched inputs must stop before execution.
4. **Run once and report.** Use the same grant ID to report the outcome.
   Keep provider credentials in the runner and return only the result
   needed for the task. Stored data can include raw inputs and results.

The [grant API](API_SPEC.md#authorized-actions-grants-and-receipts) records
`succeeded`, `failed`, `cancelled`, `timed_out` or `unknown_outcome`.
A timeout or cancellation after dispatch can leave the effect uncertain.
If a report fails, the tool may already have run. Compare the gateway's
execution attempts with the downstream record before any retry. Never
repeat an effect just to repair its report.

## SDK helper

[`runExternalAction`](../packages/sdk-js/README.md#govern-one-downstream-effect)
submits the request in `external_grant` mode. It waits for authorization,
consumes the grant and passes the approved input to `execute`. If the
callback throws, the SDK attempts to report `unknown_outcome`. See
[recovery behavior](../packages/sdk-js/README.md#recovery-in-this-source-checkout)
for how the source build handles a failed report or a completed replay.

## MCP pattern

Register only the wrapper with the host. It translates each `tools/call`
into a gateway proposal, consumes the grant and forwards the approved
arguments to the downstream server. Direct registrations, shell commands
and other routes to the tool can bypass the check.

- Use the source wrapper for newline-delimited hosts. The v0.1.1 npm
  wrapper expects `Content-Length` headers from the host. Configure the
  [downstream connection](../packages/mcp-wrapper/README.md#config) separately.
- Review the [configuration schema](../schemas/actionproxy.mcp-wrapper.v1.schema.json)
  and run [static doctor](../packages/mcp-wrapper/README.md#check-configuration-before-discovery).
  Runtime checks also enforce credential isolation. Opt-in discovery runs
  the configured commands with your OS privileges. It checks the tool
  catalog and cannot establish that your host enforces policy.
- A valid MCP result with `isError: true` reports `failed`. A downstream
  timeout reports `timed_out`. A disconnect after dispatch can produce
  `unknown_outcome`. The wrapper withholds the result if reporting fails.

### Session and result evidence

A wrapper process can span multiple conversations. The gateway derives a
scope from its session ID and verified workspace, principal and transport
context. For classified results, it records a minimized exposure before
releasing the result to the model. This includes MCP error results. If
recording fails, the wrapper withholds the result without repeating the call.

[Influence rules](POLICY_SPEC.md#content-influence-guard) can tighten later
decisions based on reviewed source classifications. Content and `_meta`
cannot assign integrity or grant permission. Starting a new process does
not clear the model's prior context. See the
[wrapper evidence format](../packages/mcp-wrapper/README.md#session-and-result-evidence).

### Experimental ChatGPT paths

The [local tunnel](../examples/chatgpt-tunnel/README.md) uses the source
wrapper and mock tools. Live interoperability remains unverified. The
v0.1.1 wrapper cannot handle the pinned client's newline framing.
The separate [Streamable HTTP endpoint](CHATGPT_MCP.md) requires a
self-hosted gateway and an external OAuth authorization server.

## What to verify

- Check the matched rule with `GET /v1/tool-calls/:id/decision-trace`.
  Use `POST /v1/policy/simulate` to test a proposed call without dispatch.
- Compare `GET /v1/tool-calls/:id/execution-attempts` against
  `GET /v1/audit?toolCallId=…` and your runner logs. Expect one dispatch
  for a successful call, zero for a denied or rejected one.
- Confirm stale policy or exposure evidence stops consumption. A decision
  tightened by influence should identify the relevant source classes
  without repeating hostile content.
- Complete the [deployment checks](ADOPTING.md#completion-contract) before
  connecting real systems.
