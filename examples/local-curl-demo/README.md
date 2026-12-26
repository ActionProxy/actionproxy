# Review one mock email with curl

Use Bash, curl and jq with an isolated local gateway, the default policy
and synthetic data. Run all commands from the repository root. After
[installing dependencies](../../CONTRIBUTING.md#development-setup), start
the mock gateway in one terminal. Skip this step if `corepack pnpm dev`
is already running.

```bash
corepack pnpm dev:server
```

## Submit and review

In a second terminal, run the following blocks in order in the same Bash
session. Use the port of your local demo if it differs from 8787.

```bash
export ACTIONPROXY_BASE_URL=http://127.0.0.1:8787
bash examples/local-curl-demo/create-doc-search.sh | jq '.id, .status, .decision'
email=$(bash examples/local-curl-demo/create-email-approval.sh)
jq '{id, status, approval}' <<< "$email"
```

The search should be `executed` and the email `pending_approval`. Fetch
the review by the approval ID returned for this email. The older
`approve-first-pending.sh` script selects whichever request is first in
the queue. Avoid it when reviewing a specific proposal.

```bash
approval_id=$(jq -er 'select(.status == "pending_approval") | .approval.id' <<< "$email") &&
review=$(curl -fsS "$ACTIONPROXY_BASE_URL/v1/approvals/$approval_id/review") &&
jq '{id: .toolCall.id, tool: .toolCall.toolName, input: .approval.originalInput,
     status: .approval.status, freshness: .freshness.state}' <<< "$review"
```

Check that the ID matches the email's tool call, the tool is
`gmail.send_email`, and the review is `pending` and `fresh`. Expect
`customer@example.com`, subject **Update** and body **Thanks for contacting
support.** Stop if any command failed or anything differs.

## Approve and inspect the audit trail

Approve only the original input using the hash from the review you checked.

```bash
decision=$(jq -ec --arg id "$approval_id" --arg call "$(jq -er .id <<< "$email")" '
  select(.approval.id == $id and .toolCall.id == $call and
         .approval.status == "pending" and .freshness.state == "fresh" and
         .toolCall.toolName == "gmail.send_email" and .reviewHash) |
  {approvedBy: "manager@example.com", inputDecision: {mode: "original"}, reviewHash}
' <<< "$review") &&
curl -fsS "$ACTIONPROXY_BASE_URL/v1/approvals/$approval_id/approve" \
  -H 'content-type: application/json' -d "$decision" |
  jq '{approval: .approval.status, email: .toolCall.status}'
```

Expect `approved` and `executed`. No real email is sent. Now try a denied
deletion and inspect the events for the email alone.

```bash
bash examples/local-curl-demo/create-denied-action.sh | jq '.id, .status, .decision'
call_id=$(jq -er .id <<< "$email") &&
curl -fsS "$ACTIONPROXY_BASE_URL/v1/audit?toolCallId=$call_id" | jq '.events[].type'
```

The deletion should be `blocked`. Look for `approval.approved` and
`tool_call.executed` in the email events. Stop the development gateway
with Ctrl+C when finished.
