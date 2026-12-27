# API spec

This document describes the ActionProxy Community v0.2 HTTP surface. The API is
a developer preview and may receive additive changes before a stable release.

## Machine-readable contract

The versioned machine-readable contract is
[`openapi/actionproxy.openapi.json`](../openapi/actionproxy.openapi.json). It is
OpenAPI 3.1, uses the JSON Schema draft 2020-12 dialect, and identifies the API
as `0.2.0`. Its Community operation inventory is checked against the actual
Fastify route modules; static web routes and routes outside the Community
boundary are excluded deliberately. Routes that exist only in an explicitly
enabled mode carry an availability note instead of being presented as
universally active.

Do not hand-edit the artifact. Change the generator and corresponding runtime
validation, then regenerate and prove there is no drift:

```bash
corepack pnpm openapi:generate
corepack pnpm openapi:check
corepack pnpm test:openapi
```

The OpenAPI document references the versioned
[policy](../schemas/actionproxy.policy.v1.schema.json) and
[MCP-wrapper](../schemas/actionproxy.mcp-wrapper.v1.schema.json) schemas. For an
AI coding agent, use these files and the versioned conformance fixtures rather
than scraping examples. Runtime validation remains authoritative for any
security invariant that OpenAPI or JSON Schema cannot express.

## Conventions

- Default base URL: `http://127.0.0.1:8787`.
- JSON request bodies use `Content-Type: application/json`.
- Unknown top-level submission fields fail strict validation with `400`.
- Submission, approval decision, grant, policy write and simulation routes
  check UTF-8 JSON before parsing. Duplicate keys, NULs, unpaired surrogates,
  excessive nesting (over 64 levels), non-finite numbers, nonzero values
  that underflow to zero and unsafe integers are rejected. Use strings for
  large identifiers. Other fractional values use JavaScript number precision.
- IDs are opaque strings and must not be parsed for authority.
- Timestamps are ISO 8601 UTC strings.
- Tool input and result values are JSON objects.
- `Idempotency-Key` is recommended for every submission and required by the
  authenticated stdio MCP adapter.

Common errors use an `error` code and may include `message` or validation
`details`:

```json
{
  "error": "invalid_request",
  "message": "The request could not be validated."
}
```

Expected statuses include `400` invalid request, `401` unauthenticated, `403`
forbidden, `404` unknown record/route, `409` lifecycle or idempotency conflict,
`413` oversized payload, and `500` internal failure. Unexpected internal errors
return `internal_error` with a `requestId` for correlation. [Check the action](TROUBLESHOOTING.md#a-request-timed-out-or-the-runner-stopped)
before repeating any downstream operation.

## Authentication

`ACTIONPROXY_AUTH_MODE` selects one of:

- `none`: loopback development only; uses an implicit local administrator;
- `api_key`: `Authorization: Bearer <key>`;
- `oidc_jwt`: a bearer JWT validated under the configured legacy/migration/PQC-required algorithm profile against the configured issuer,
  audience, key material, time bounds, subject, and scopes.

Handlers enforce scopes such as `tool_call:submit`, `tool_call:read`,
`approval:read`, `approval:approve`, `approval:reject`, `audit:read`,
`policy:read`, `policy:write`, `execution_grant:consume`, and
`admin:integrations`. Authentication creates the authoritative
workspace/principal context; request bodies cannot select it.

The standard `/mcp` resource has stricter OAuth requirements described below.

## Health and console

### `GET /health`

Returns:

```json
{ "ok": true, "service": "actionproxy-server" }
```

### `GET /app` and `GET /app/*`

Serve the bundled Community console when `ACTIONPROXY_WEB_DIST_PATH` exists.
Docker exposes the console at `/app#/demo`.

## Local Quickstart status

These routes are registered only when explicit Quickstart mode is enabled for a
local deployment using `AUTH_MODE=none` and mock execution. Otherwise both
routes return `404`. The snapshot is ephemeral setup transport state; it is not
stored in the governance database or audit chain.

### `GET /v1/demo/quickstart/status/:sessionId`

Returns the current `actionproxy.quickstart.v1` snapshot for the one active
concierge session. The browser can read this route without receiving the update
token. Unknown, old, disabled, and not-yet-published sessions return `404`.
A `tunnel_ready` heartbeat older than 15 seconds is rendered as
`tunnel_stopped` with a fixed remediation code.

### `PUT /v1/demo/quickstart/status/:sessionId`

Replaces the current snapshot when
`X-ActionProxy-Quickstart-Token` matches the random launcher-held token. The
strict body contains only:

```json
{
  "schemaVersion": "actionproxy.quickstart.v1",
  "sessionId": "550e8400-e29b-41d4-a716-446655440000",
  "journey": "chatgpt",
  "setupStage": "tunnel_ready",
  "approvalTimeoutMs": 300000,
  "checks": [
    { "id": "gateway", "state": "pass" },
    { "id": "tunnel_readiness", "state": "pass" }
  ],
  "tunnelUiUrl": "http://127.0.0.1:49152/ui"
}
```

The server owns `startedAt` and `updatedAt`. IDs, states, stages, and
remediation codes are closed enumerations; duplicate checks and arbitrary
messages, paths, environment data, command output, payloads, and credentials
are rejected. A tunnel UI URL must be loopback HTTP.

The launcher generates a second, distinct origin token for the bundled stdio
MCP wrapper. Only authenticated `POST /v1/mcp/tool-calls` requests carrying
that private header receive the server-derived active-session Quickstart
origin marker. Ordinary `POST /v1/tool-calls` always strips reserved origin
fields, even if a caller supplies either Quickstart token.

## Tool calls

### `POST /v1/tool-calls`

Submits a proposed action. The strict body is:

```json
{
  "toolName": "gmail.send_email",
  "input": {
    "to": "customer@example.com",
    "subject": "Update",
    "body": "Resolved"
  },
  "requestedBy": "support-agent",
  "agentId": "agent-1",
  "reason": "Send the reviewed support update",
  "action": {
    "executionMode": "external_grant",
    "operation": { "kind": "external_send", "name": "send email" },
    "protocol": "actionproxy_http",
    "resources": [{ "type": "email.recipient", "id": "customer@example.com" }],
    "source": { "type": "agent", "id": "agent-1" },
    "context": {}
  },
  "metadata": {}
}
```

Required fields are `toolName`, `input`, `agentId`, and `reason`.
`requestedBy` defaults to the authenticated principal. `action` and `metadata`
are optional assertions; the HTTP adapter derives trusted protocol, actor,
workspace, environment, and idempotency context itself.

`action.executionMode` is `local_mock` or `external_grant`. Operation kinds are
`custom`, `delete`, `external_send`, `financial`, `read`, or `write`.

The response contains the stored `toolCall`, effective `decision`, and `reason`.
Depending on policy it may also contain:

- immediate local mock `result` and signed `receipt`;
- a pending `approval`;
- an authorized external `executionGrant` and `receipt`;
- a blocked record with no execution authority.

No downstream side effect is permitted while the call is pending or blocked.

### `GET /v1/tool-calls`

Lists workspace records. Optional query filters are `decision`, `status`,
`toolName`, `runId`, `sessionId`, and `limit` (`1..1000`). Returns
`{ "toolCalls": [...] }`.

### `GET /v1/tool-calls/:id`

Returns one redacted tool-call record.

### `GET /v1/tool-calls/:id/decision-trace`

Returns the selected exact/wildcard/default rule, sourced canonical policy
context, condition evaluation, policy identity, and any content-influence
intersection evidence.

### `GET /v1/tool-calls/:id/execution-attempts`

Returns immutable attempt reservations and normalized outcomes visible to the
current workspace.

### `GET /v1/tool-calls/:id/remediation-plan`

Returns an available governed remediation descriptor for a completed action,
or a not-found/conflict response when no safe descriptor exists.

### `POST /v1/tool-calls/:id/remediation`

Creates a new linked tool call from the stored descriptor. Optional fields are
`input`, `agentId`, `requestedBy`, `reason`, and `metadata`. The new call passes
through normal policy and never rewrites the original record.

## Approvals

### `GET /v1/approvals/pending`

Lists approvals the authenticated reviewer may inspect.

### `GET /v1/approvals/:id`

Returns the approval and related tool call with read-time redaction.

### `GET /v1/approvals/:id/review`

Returns exact review evidence, including original input/envelope hashes,
policy identity, eligible approvers, content-influence explanation when
applicable, and a `reviewHash` for decision binding.

### `POST /v1/approvals/:id/approve`

Unknown fields in the approval body or input choice return HTTP 400. An
edit is rechecked against the policy using its final arguments. A failed
policy recheck returns a conflict before execution. The original input
remains part of the approval.

To approve the original payload, send the hash from the review.

```json
{
  "approvedBy": "reviewer@example.com",
  "inputDecision": { "mode": "original" },
  "reviewHash": "..."
}
```

Or approves edited input in a single-reviewer flow:

```json
{
  "approvedBy": "reviewer@example.com",
  "inputDecision": {
    "mode": "edited",
    "input": {
      "to": "customer@example.com",
      "subject": "Reviewed update",
      "body": "Replacement"
    }
  },
  "reviewHash": "..."
}
```

The legacy `editedInput` form remains accepted for compatibility:

```json
{
  "approvedBy": "reviewer@example.com",
  "editedInput": {
    "to": "customer@example.com",
    "subject": "Reviewed update",
    "body": "Replacement"
  },
  "reviewHash": "..."
}
```

ActionProxy retains the original and edited payload evidence, re-evaluates
policy against the edited input, and binds the receipt, grant, execution
attempt, hashes, and execution to that approved input. Edited input is rejected
when the action is marked `approvalInputMode: "original_only"` or the approval
requires more than one reviewer. Community does not register an approval
revision route; an unknown route returns `404`.

### `POST /v1/approvals/:id/reject`

Rejects with reviewer identity and reason. It creates no execution grant.

### `POST /v1/approvals/:id/cancel`

Cancels an outstanding approval when the caller has the required authority.

### `POST /v1/approvals/:id/notifications/resend`

Retries configured notification delivery. It does not change the decision.

Approval finalization is atomic. Concurrent or repeated terminal requests can
produce only one winner and cannot execute twice.

## Authorized actions, grants, and receipts

### `GET /v1/authorized-actions`

The default `status=waiting` lists available external grants. Use
`status=all` for history or filter by `completed`, `consumed`, `expired`,
`failed` or `stale`. A stale grant was issued under a different policy.
Availability can change after the response. The consume operation makes
the final decision.

### `POST /v1/execution-grants/:id/consume`

Atomically consumes a signed single-use grant before downstream dispatch. The
request repeats the exact binding information required by the SDK runner. A
replay, expiry, mismatched action/input/envelope/receipt/policy, or stale
authorization prevents dispatch. Authorization already reserved the attempt.
Consumption moves it to `dispatched` in the same transaction as spending the
grant. An approval deadline can shorten the configured grant lifetime.

### `POST /v1/execution-grants/:id/outcome`

Reports one normalized downstream outcome for the consumed attempt. Outcomes
cover success, failure, timeout, cancellation, and unknown/ambiguous results.
Reporting appends evidence and never authorizes another dispatch.

### `GET /v1/receipts/:id`

Returns a signed action receipt with policy/approval binding and immutable
outcome history. This audit-scoped evidence endpoint intentionally includes the
receipt signature; unlike tool-call projections, it never returns an execution
grant nonce or signature. Receipts authorize only the exact hashed action
instance.

## Audit

### `GET /v1/audit`

Lists visible, redacted events. Supported query parameters are `toolCallId`,
`from`, `to`, `limit` (1–5000, default 100) and `format` (`json` or `siem`).
Date boundaries are inclusive. Use ISO 8601 timestamps with a UTC designator
or offset. A date alone means midnight UTC at the start of that date.
Unsupported parameters such as `type` and `cursor` return HTTP 400 on all three audit routes.

### `GET /v1/audit/export`

Returns a JSON or SIEM NDJSON export using the list filters except `limit`.
SQLite reads in batches. The server still assembles the response in memory.
Use bounded time ranges for large histories.

### `GET /v1/audit/verify`

Checks the newest `limit` events (default and maximum 10,000) against the
preceding event when one exists. Returns verification status and detected
errors for that window. The response sets `partial` to true if older events exist.
A successful check does not attest to older history
or establish an independent external anchor.

Stored audit payloads may contain full sensitive inputs/results even when the
API representation is redacted.

## Policy

### `GET /v1/policy`

Returns the current parsed policy file and a strong `ETag` header.
Retain the quoted validator to protect a subsequent policy replacement.

### `GET /v1/policy/summary`

Returns deterministic rule counts and current policy identity for the console.

### `GET /v1/policy/presets`

Returns fixed Community demo presets. Presets are authoring suggestions; the
loaded YAML remains authoritative.

### `POST /v1/policy/simulate`

Evaluates a proposed tool call without approval creation or execution. It uses
the same strict canonical HTTP context and returns decision trace evidence.

### `PUT /v1/policy`

Validates and writes the local YAML policy, records an audit event, and updates
policy for later submissions. Existing records are not rewritten.
Send the optional `If-Match` header with the validator from `GET /v1/policy`.
A mismatch returns HTTP 412 with `error: policy_changed` and leaves the policy
unchanged. Reload the full policy and review the edit again. The wildcard
`*` accepts any existing revision. Omitting the header preserves unconditional
replacement. Revision checking applies within the active policy manager and
does not coordinate separate processes editing the YAML file.

A failed replacement returns HTTP 500 with `policy_write_failed` and leaves
the previous file in place. With `policy_applied_incompletely`, the new policy
is already active. Reload it and check audit storage and detector coverage.

### Policy detector

- `GET /v1/policy/detector`
- `POST /v1/policy/detector/:id/apply`
- `POST /v1/policy/detector/:id/dismiss`

Detector records contain tool/source/schema metadata and suggestions, not raw
tool inputs. Applying a suggestion creates an ordinary validated YAML rule.

## Approver directory

- `GET /v1/approvers`
- `POST /v1/approvers/users`
- `PUT /v1/approvers/users/:id`
- `DELETE /v1/approvers/users/:id`
- `POST /v1/approvers/groups`
- `PUT /v1/approvers/groups/:id`
- `DELETE /v1/approvers/groups/:id`

Telegram identity linking uses:

- `POST /v1/approvers/users/:id/telegram-connect`
- `POST /v1/approvers/users/:id/telegram-connect/poll`
- `DELETE /v1/approvers/users/:id/telegram-connection`

Directory delivery identifiers do not grant approval authority. Authenticated
principal/group checks remain authoritative. To bind a pre-existing directory
record, an authenticated caller with `admin:approvers` sends its exact OIDC
subject as `principalId` to `PUT /v1/approvers/users/:id`; the workspace comes
from authentication, the route never creates a missing id, and duplicate
authorization identities return `409`.

## Approval channels and MCP profiles

### `GET /v1/integrations`

Returns Community integration status for Slack, Telegram, email, local mock
tools, and MCP wrapper profiles. Secret values are never returned.

Channel configuration/test routes are:

- `PUT /v1/integrations/slack`
- `POST /v1/integrations/slack/test`
- `PUT /v1/integrations/telegram`
- `POST /v1/integrations/telegram/test`
- `PUT /v1/integrations/email`
- `POST /v1/integrations/email/test`

The email transport is local outbox or operator-owned SMTP. Callback routes are
`POST /v1/slack/interactions` and `POST /v1/telegram/webhook`; each validates
the provider signature/secret and maps the provider identity to an authorized
principal.

Local mock-tool configuration uses `PUT /v1/integrations/tools/:id`.

MCP wrapper profiles use:

- `PUT /v1/integrations/mcp-wrapper/profiles/:id`
- `GET /v1/integrations/mcp-wrapper/profiles/:id/yaml`
- `POST /v1/integrations/mcp-wrapper/profiles/:id/sync-tools`

Profile IDs are restricted to `A-Z`, `a-z`, digits, `.`, `_`, and `-`. A profile
contains one downstream command plus ActionProxy connection/polling settings.
Server-side discovery is disabled unless explicitly enabled because profile
commands run with the server process's operating-system privileges.

## Auth administration and dashboard

- `GET /v1/me` returns the current server-derived identity and scopes.
- `POST /v1/service-accounts` creates a scoped service account.
- `POST /v1/service-accounts/:id/keys` creates a key whose plaintext is returned
  only once; stored key material is hashed.
- `GET /v1/dashboard/overview` returns the Community console summary.

## Authenticated stdio MCP adapter

### `POST /v1/mcp/tool-calls`

Uses the same strict body as `POST /v1/tool-calls`. It additionally requires a
header-safe `Idempotency-Key` and canonical UUID in
`X-ActionProxy-MCP-Session-Id`. The adapter derives its identity, protocol,
execution mode, idempotency, and opaque influence scope. Body metadata cannot
mint these values.

### `GET /v1/mcp/tool-calls/:id`

Requires the same session header and rejects reads from another authenticated
principal, OAuth/API client, adapter, or influence scope.

## Standard Streamable HTTP MCP

The advanced `/mcp` path is experimental and production-shaped, not
production-complete.

### Protected-resource metadata

- `GET /.well-known/oauth-protected-resource`
- `GET /.well-known/oauth-protected-resource/mcp`

The metadata names the exact configured resource and external authorization
server. ActionProxy is not the authorization server.

### `POST /mcp`

Accepts Streamable HTTP MCP JSON-RPC for initialization, tool listing, tool
calls, status/resume behavior, and cancellation. Requests require a profile-accepted OAuth
access token with exact `/mcp` audience/resource binding, least-privilege scopes,
subject, and unambiguous `client_id`/`azp` identity. API keys, implicit local
identity, wildcard scopes, and wrong-audience tokens are rejected.

Sessions are signed and bound to workspace, principal, OAuth client, resource,
and MCP protocol version. Exact same-session replay returns the prior result;
changed replay conflicts. Request/response sizes, origin, and duration are
bounded. A transport timeout does not prove provider cancellation and is never
automatically retried.

### `GET /mcp` and `DELETE /mcp`

Support the Streamable HTTP session transport behavior and authenticated
session termination where applicable.

See `CHATGPT_MCP.md` for deployment responsibilities and honest limitations.

## Compatibility boundary

The compatibility target is the existing pre-release core tool-call, approval,
receipt, audit, approver, and content-exposure data recognized by Community
migrations. Interfaces outside this documented v0.1 surface have no public
compatibility guarantee. An unknown Community route returns `404`.

## PQC readiness diagnostics

`GET /v1/security/pqc-readiness` requires `admin:integrations` and `audit:read`.
It returns profile, observed algorithm/rejection counters, runtime probe, MAC key
IDs/deadlines and named unresolved dependencies, without secrets or token claims.
Unmeasured transport, issuer provenance and anchoring remain unknown. See
[the migration guide](security/PQC_MIGRATION.md) for strict-route availability.
Receipt version may be `actionproxy.receipt.v2` when the rotating MAC keyring is
configured; historical v1 records and hashes retain their semantics.
