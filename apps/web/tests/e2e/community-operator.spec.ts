import { randomUUID } from "node:crypto";
import { appendFile, readFile } from "node:fs/promises";
import {
  ActionProxyClient,
  ActionProxyReplayError,
  ActionProxyWaitTimeoutError,
  runExternalAction,
} from "../../../../packages/sdk-js/src/index";
import { expect, test, type Page } from "./support/community-server";
import type { ApprovalReview, AuditEvent, JsonObject } from "../../src/types";

const email = {
  body: "Draft before review",
  subject: "Request summary",
  to: "original@example.test",
};

async function propose(
  page: Page,
  input: JsonObject = email,
  external = false,
) {
  const response = await page.request.post("/v1/tool-calls", {
    data: {
      agentId: "operator-e2e",
      requestedBy: "agent@example.test",
      reason: "Exercise a local review",
      toolName: external ? "local.write_note" : "gmail.send_email",
      ...(external && { action: { executionMode: "external_grant" } }),
      input,
    },
  });
  await expect(response).toBeOK();
  const body = await response.json();
  expect(body).toMatchObject({
    status: "pending_approval",
    id: expect.any(String),
    approval: { id: expect.any(String), status: "pending" },
  });
  return { id: body.id as string, approvalId: body.approval.id as string };
}

async function audit(page: Page, id: string): Promise<AuditEvent[]> {
  const response = await page.request.get(`/v1/audit?toolCallId=${id}`);
  await expect(response).toBeOK();
  return (await response.json()).events;
}

async function attachView(page: Page, name: string) {
  const path = test.info().outputPath(`${name}.png`);
  await page.screenshot({ path, animations: "disabled", fullPage: true });
  await test.info().attach(name, {
    path,
    contentType: "image/png",
  });
}

test("an operator edits a queued proposal and can trace the executed input back to the original", async ({
  page,
}) => {
  const { id, approvalId } = await propose(page);
  await page.goto("/app#/");
  await page.getByRole("link", { name: /Pending approvals/ }).click();
  const item = page.getByRole("link").filter({ hasText: id });
  await expect(item).toContainText("gmail.send_email");
  await item.click();
  await expect(page).toHaveURL(new RegExp(`#/approvals/${approvalId}$`));
  const actor = page.getByLabel("Decision actor");
  const approve = page.getByRole("button", { name: "Approve exact proposal" });
  const reject = page.getByRole("button", { name: "Reject", exact: true });
  await expect(approve).toBeEnabled();
  await actor.fill("  ");
  await expect(approve).toBeDisabled();
  await expect(reject).toBeDisabled();
  const reviewer = "reviewer@example.test";
  await actor.fill(reviewer);
  await reject.click();
  await expect(page.getByLabel("Rejection reason")).toBeFocused();
  await page.getByLabel("Rejection reason").fill("   ");
  await expect(
    page.getByRole("button", { name: "Confirm rejection" }),
  ).toBeDisabled();
  await expect(approve).toBeDisabled();
  await page.getByRole("button", { name: "Cancel" }).click();
  await expect(reject).toBeFocused();

  await page.getByText("Technical details and integrity evidence").click();
  const editor = page.getByLabel("Approved input JSON");
  expect(JSON.parse(await editor.inputValue())).toEqual(email);
  for (const [draft, error] of [
    ['{"to":"one","to":"two"}', "duplicate keys"],
    ["[]", "must be an object"],
    ['{"n":9007199254740993}', "out of range"],
  ] as const) {
    await editor.fill(draft);
    await expect(editor).toHaveAttribute("aria-invalid", "true");
    await expect(page.getByRole("alert")).toContainText(error);
    await expect(approve).toBeDisabled();
  }
  const edited = {
    ...email,
    to: "reviewed@example.test",
    subject: "Final summary",
  };
  await editor.fill(JSON.stringify(edited, null, 2));
  const preview = page.getByRole("region", {
    name: "Email waiting for review",
  });
  await expect(preview).toContainText(edited.to);
  await expect(preview).toContainText("Edited in technical details");
  await expect(preview).not.toContainText(email.to);
  const hash = page.getByText(/Edited input hash: [0-9a-f]{64}/);
  await expect(hash).toBeVisible();
  const approvedInputHash = (await hash.innerText()).split(": ").at(-1);
  expect(approvedInputHash).toMatch(/^[a-f0-9]{64}$/);
  const reviewHash = await page
    .locator('dt:text-is("Review hash") + dd')
    .innerText();
  expect(reviewHash).toMatch(/^[a-f0-9]{64}$/);
  await attachView(page, "edited-proposal");
  const submitted = page.waitForRequest(
    `**/v1/approvals/${approvalId}/approve`,
  );
  await page.getByRole("button", { name: "Approve edited proposal" }).click();
  expect((await submitted).postDataJSON()).toEqual({
    approvedBy: reviewer,
    inputDecision: { mode: "edited", input: edited },
    reviewHash,
  });
  await expect(page.getByText(/Execution completed/)).toBeVisible();
  await page.reload();
  await expect(page.getByText(edited.to, { exact: true })).toBeVisible();
  await expect(page.getByLabel("Decision actor")).toHaveCount(0);
  const stored = await page.request.get(`/v1/approvals/${approvalId}`);
  await expect(stored).toBeOK();
  const record = await stored.json();
  expect(record).toMatchObject({
    approval: {
      status: "approved",
      originalInput: email,
      editedInput: edited,
      approvedInputHash,
      originalInputHash: expect.stringMatching(/^[0-9a-f]{64}$/),
    },
    toolCall: {
      id,
      input: edited,
      status: "executed",
      result: { to: edited.to, subject: edited.subject },
    },
  });
  expect(record.approval.originalInputHash).not.toBe(approvedInputHash);
  const events = await audit(page, id);
  expect(
    events.filter((event) => event.type === "approval.approved"),
  ).toMatchObject([
    {
      approvalId,
      data: {
        inputDecision: "edited",
        originalInput: email,
        editedInput: edited,
        approvedInputHash,
        originalInputHash: record.approval.originalInputHash,
        reviewHash,
      },
    },
  ]);
  expect(
    events.filter((event) => event.type === "tool_call.executed"),
  ).toHaveLength(1);
});

test("a stale or mismatched review blocks both decisions until refresh, then reconciles a lost response", async ({
  page,
}) => {
  const { id, approvalId } = await propose(page);
  const url = `/v1/approvals/${approvalId}`;
  let state: "stale" | "mismatch" | "fresh" = "stale";
  await page.route(`${url}/review`, async (route) => {
    if (state === "fresh") return route.continue();
    const response = await route.fetch();
    const review: ApprovalReview = await response.json();
    if (state === "stale") {
      review.freshness.state = "stale";
      review.freshness.warnings = [
        { code: "expired", severity: "stale", message: "Review expired." },
      ];
    } else {
      review.approval.id = "different-review";
    }
    await route.fulfill({ response, json: review });
  });
  await page.goto(`/app#/approvals/${approvalId}`);
  const refresh = page.getByRole("button", { name: "Refresh review" });
  const approve = page.getByRole("button", { name: "Approve exact proposal" });
  const reject = page.getByRole("button", { name: "Reject", exact: true });
  await expect(page.getByRole("alert")).toContainText("Review expired.");
  await expect(approve).toBeDisabled();
  await expect(reject).toBeDisabled();
  state = "mismatch";
  await refresh.click();
  await expect(page.getByRole("alert")).toContainText(
    "mismatched approval review",
  );
  await expect(approve).toBeDisabled();
  await expect(reject).toBeDisabled();
  state = "fresh";
  await refresh.click();
  await expect(approve).toBeEnabled();
  await expect(reject).toBeEnabled();
  await expect(page.getByRole("alert")).toHaveCount(0);

  // Commit on the real gateway, then lose only the HTTP response to the UI.
  let submissions = 0;
  await page.route(`${url}/approve`, async (route) => {
    submissions++;
    const response = await route.fetch();
    await expect(response).toBeOK();
    await route.abort("failed");
  });
  await approve.click();
  await expect(page.getByText(/Execution completed/)).toBeVisible();
  await expect(page.getByRole("alert")).toHaveCount(0);
  await expect(approve).toHaveCount(0);
  await expect(reject).toHaveCount(0);
  expect(submissions).toBe(1);
  const events = await audit(page, id);
  for (const type of [
    "approval.approved",
    "execution.attempt_dispatched",
    "tool_call.executed",
  ]) {
    expect(
      events.filter((event) => event.type === type),
      type,
    ).toHaveLength(1);
  }
});

test("a fresh review expires while open and requires a deliberate refresh", async ({
  page,
}) => {
  const { approvalId } = await propose(page);
  try {
    await page.clock.install();
    await page.goto(`/app#/approvals/${approvalId}`);
    const approve = page.getByRole("button", {
      name: "Approve exact proposal",
    });
    const reject = page.getByRole("button", { name: "Reject", exact: true });
    await expect(approve).toBeEnabled();
    await page.clock.fastForward(301_000);
    await expect(approve).toBeDisabled();
    await expect(reject).toBeDisabled();
    await expect(page.getByRole("alert")).toContainText("review is stale");
    await page.getByRole("button", { name: "Refresh review" }).click();
    await expect(approve).toBeEnabled();
    await expect(reject).toBeEnabled();
    await expect(page.getByRole("alert")).toHaveCount(0);

    // Resume after another five minutes, without giving timers a turn first.
    const submissions: string[] = [];
    page.on("request", (request) => {
      if (request.url().endsWith("/approve")) submissions.push(request.url());
    });
    await page.clock.setSystemTime(new Date(Date.now() + 660_000));
    await approve.click();
    await expect(page.getByRole("alert")).toContainText("review is stale");
    expect(submissions).toEqual([]);
  } finally {
    const cleanup = await page.request.post(
      `/v1/approvals/${approvalId}/reject`,
      {
        data: { rejectedBy: "e2e@example.test", reason: "Finish expiry test" },
      },
    );
    await expect(cleanup).toBeOK();
  }
});

test("a rejected request that never reached the gateway preserves the reason for one explicit retry", async ({
  page,
}) => {
  const { id, approvalId } = await propose(page);
  await page.goto(`/app#/approvals/${approvalId}`);
  const reason = "This message was already sent.";
  await page.getByRole("button", { name: "Reject", exact: true }).click();
  const field = page.getByLabel("Rejection reason");
  await field.fill(reason);
  const confirm = page.getByRole("button", { name: "Confirm rejection" });
  let posts = 0;
  await page.route(`/v1/approvals/${approvalId}/reject`, (route) => {
    posts++;
    return posts === 1
      ? route.fulfill({ status: 503, json: { message: "Offline" } })
      : route.continue();
  });
  await confirm.click();
  await expect(page.getByRole("alert")).toContainText(
    "The proposal is still pending.",
  );
  await expect(field).toHaveValue(reason);
  expect(posts).toBe(1);
  const pending = await page.request.get(`/v1/approvals/${approvalId}`);
  await expect(pending).toBeOK();
  expect((await pending.json()).approval.status).toBe("pending");
  await confirm.click();
  await expect(page.getByText("Rejected. Nothing was sent.")).toBeVisible();
  expect(posts).toBe(2);
  const events = await audit(page, id);
  expect(
    events.filter((event) => event.type === "approval.rejected"),
  ).toMatchObject([{ approvalId, data: { reason } }]);
  expect(
    events
      .map((event) => event.type)
      .filter((type) =>
        /^(execution[._]|receipt\.|tool_call\.executed)/.test(type),
      ),
  ).toEqual([]);
});

test("a second tab's rejection supersedes an open review without executing anything", async ({
  page,
  context,
}) => {
  const { id, approvalId } = await propose(page);
  const reviewUrl = `/app#/approvals/${approvalId}`;
  const other = await context.newPage();
  await Promise.all([page.goto(reviewUrl), other.goto(reviewUrl)]);
  const approve = page.getByRole("button", { name: "Approve exact proposal" });
  await expect(approve).toBeEnabled();
  await other.getByRole("button", { name: "Reject", exact: true }).click();
  await other.getByLabel("Rejection reason").fill("Duplicate proposal");
  await other.getByRole("button", { name: "Confirm rejection" }).click();
  await expect(other.getByText("Rejected. Nothing was sent.")).toBeVisible();
  await other.close();
  await page.bringToFront();
  await expect(page.getByText("Rejected. Nothing was sent.")).toBeVisible();
  await expect(approve).toHaveCount(0);
  await expect(page.getByLabel("Decision actor")).toHaveCount(0);
  const events = await audit(page, id);
  expect(
    events.filter((event) => event.type === "approval.rejected"),
  ).toHaveLength(1);
  const attempts = await page.request.get(
    `/v1/tool-calls/${id}/execution-attempts`,
  );
  await expect(attempts).toBeOK();
  expect((await attempts.json()).attempts).toEqual([]);
});

test("an approval losing a race with another channel reconciles the conflict without dispatch", async ({
  page,
}) => {
  const { id, approvalId } = await propose(page, { fileName: "race.md" }, true);
  const url = `/v1/approvals/${approvalId}`;
  await page.goto(`/app#/approvals/${approvalId}`);
  // Let a second client commit after the click but before the POST arrives.
  await page.route(`${url}/approve`, async (route) => {
    const rejected = await page.request.post(`${url}/reject`, {
      data: { rejectedBy: "other@example.test", reason: "Superseded" },
    });
    await expect(rejected).toBeOK();
    await route.continue();
  });
  const response = page.waitForResponse(`**${url}/approve`);
  await page.getByRole("button", { name: "Approve exact proposal" }).click();
  expect((await response).status()).toBe(409);
  await expect(page.getByText("Rejected. Nothing executed.")).toBeVisible();
  await expect(page.getByLabel("Decision actor")).toHaveCount(0);
  await expect(page.getByRole("alert")).toHaveCount(0);
  const attempts = await page.request.get(
    `/v1/tool-calls/${id}/execution-attempts`,
  );
  await expect(attempts).toBeOK();
  expect((await attempts.json()).attempts).toEqual([]);
  const types = (await audit(page, id)).map((event) => event.type);
  expect(types.filter((type) => type === "approval.rejected")).toHaveLength(1);
  expect(
    types.filter((type) =>
      /^(approval\.approved|execution[._]|receipt\.)/.test(type),
    ),
  ).toEqual([]);
});

test("malformed and missing deep links preserve a path back to the overview", async ({
  page,
}) => {
  const errors: Error[] = [];
  page.on("pageerror", (error) => errors.push(error));
  for (const [path, title] of [
    ["tool-calls/%", "Page not found"],
    ["approvals/no-such-review", "Could not load this record"],
    ["tool-calls/no-such-call", "Could not load this record"],
  ] as const) {
    await page.goto(`/app#/${path}`);
    await expect(page.getByRole("heading", { name: title })).toBeVisible();
    if (path === "tool-calls/%") await attachView(page, "recovered-link");
    await page.getByRole("link", { name: "Return to overview" }).click();
    await expect(
      page.getByRole("region", { name: "Gateway overview" }),
    ).toBeVisible();
  }
  expect(errors).toEqual([]);
});

test("masked input stays read-only and SIEM export recovers with only the selected call", async ({
  page,
}) => {
  const canary = randomUUID();
  // An unfiltered export must fail this test even on an otherwise empty gateway.
  const control = await page.request.post("/v1/tool-calls", {
    data: {
      agentId: "operator-e2e",
      requestedBy: "agent@example.test",
      reason: "Unrelated request",
      toolName: "docs.search",
      input: { query: "refund policy" },
    },
  });
  await expect(control).toBeOK();
  const other = await control.json();
  expect(other).toMatchObject({ id: expect.any(String), status: "executed" });
  const { id, approvalId } = await propose(page, {
    ...email,
    headers: { authorization: canary },
  });
  await page.goto(`/app#/approvals/${approvalId}`);
  await expect(page.getByText(/Some values are hidden/)).toBeVisible();
  for (const path of [
    `/v1/approvals/${approvalId}`,
    `/v1/approvals/${approvalId}/review`,
  ]) {
    const raw = await page.request.get(path);
    await expect(raw).toBeOK();
    expect(await raw.text(), path).not.toContain(canary);
  }
  await page.getByText("Technical details and integrity evidence").click();
  const editor = page.getByLabel("Approved input JSON");
  await expect(editor).toBeDisabled();
  expect(JSON.parse(await editor.inputValue()).headers).toEqual({
    authorization: "[REDACTED]",
  });
  expect(await page.content()).not.toContain(canary);
  const submission = page.waitForRequest(
    `**/v1/approvals/${approvalId}/approve`,
  );
  await page.getByRole("button", { name: "Approve exact proposal" }).click();
  expect((await submission).postDataJSON().inputDecision).toEqual({
    mode: "original",
  });
  await expect(page.getByText(/Execution completed/)).toBeVisible();
  await page
    .getByRole("navigation")
    .getByRole("link", { name: "Audit" })
    .click();
  const search = page.getByLabel("Audit search");
  const siem = page.getByRole("button", { name: "Export SIEM" });
  await search.fill(approvalId);
  await expect(siem).toBeDisabled();
  await expect(page.getByText(id, { exact: true })).toBeVisible();
  await search.fill(id);
  const group = page.getByRole("article").filter({ hasText: id });
  await group.getByRole("button", { name: /Show \d+ events/ }).click();
  const event = group
    .locator("details")
    .filter({ hasText: "approval.approved" });
  await event.locator("summary").click();
  await expect(event.locator("pre")).toContainText("[REDACTED]");
  expect(await page.content()).not.toContain(canary);
  await group.getByRole("button", { name: "Hide events" }).click();
  await expect(group.locator("details")).toHaveCount(0);
  await page.route(
    "**/v1/audit/export?*",
    (route) =>
      route.fulfill({
        status: 503,
        json: { message: "Audit export temporarily unavailable" },
      }),
    { times: 1 },
  );
  await siem.click();
  await expect(page.getByRole("alert")).toContainText(
    "Audit export temporarily unavailable",
  );
  await expect(search).toHaveValue(id);
  const pending = page.waitForEvent("download");
  await siem.click();
  const file = await pending;
  await expect(page.getByRole("alert")).toHaveCount(0);
  expect(file.suggestedFilename()).toMatch(/\.ndjson$/);
  const contents = await readFile(await file.path(), "utf8");
  expect(contents).not.toContain(canary);
  expect(contents).not.toContain(other.id);
  const rows = contents
    .trim()
    .split("\n")
    .map((line) => JSON.parse(line));
  const events = await audit(page, id);
  expect(events.length).toBeGreaterThan(0);
  expect(JSON.stringify(events)).not.toContain(canary);
  expect(rows).toMatchObject(
    events.map((record) => ({
      event_id: record.id,
      tool_call_id: id,
      actionproxy_type: record.type,
    })),
  );
  await search.clear();
  await expect(
    page.getByText(/Exports include the full audit log/),
  ).toBeVisible();
});

for (const outcome of ["succeeded", "failed"] as const) {
  test(`the runner queue distinguishes approval from dispatch and a ${outcome} outcome`, async ({
    page,
  }) => {
    const input = { fileName: "draft.md", content: "Example note for review" };
    const { id, approvalId } = await propose(page, input, true);
    await page.goto("/app#/connect");
    await page.getByRole("link", { name: /Open Pending approvals/ }).click();
    await page.getByRole("link").filter({ hasText: id }).click();
    await expect(page.getByText("External execution grant.")).toBeVisible();
    const preview = page.getByRole("region", {
      name: "File waiting for review",
    });
    await expect(preview).toContainText(input.fileName);
    await expect(preview).toContainText(input.content);
    const approval = page.waitForResponse(
      `**/v1/approvals/${approvalId}/approve`,
    );
    await page.getByRole("button", { name: "Approve exact proposal" }).click();
    await expect(
      page.getByText(/waiting for the external runner's result/),
    ).toBeVisible();
    const { toolCall } = await (await approval).json();
    expect(toolCall).toMatchObject({ id, status: "authorized" });
    const grantId = toolCall.result.grant.id;
    const nav = page.getByRole("navigation", { name: "Admin view" });
    await nav.getByRole("link", { name: "Runner queue" }).click();
    const card = page.getByRole("article").filter({ hasText: id });
    await expect(card.getByText(grantId, { exact: true })).toBeVisible();
    await expect(card.getByText("waiting", { exact: true })).toBeVisible();

    // Exercise the real HTTP runner protocol without writing any files.
    const url = `/v1/execution-grants/${grantId}`;
    const consume = () =>
      page.request.post(`${url}/consume`, {
        data: { input, toolCallId: id, toolName: "local.write_note" },
      });
    await expect(await consume()).toBeOK();
    const refresh = page.getByRole("button", { name: "Refresh gateway data" });
    await refresh.click();
    await expect(card.getByText("consumed", { exact: true })).toBeVisible();
    await expect(
      await page.request.post(`${url}/outcome`, {
        data:
          outcome === "succeeded"
            ? { status: outcome, result: { simulated: true } }
            : { status: outcome, error: "Simulated runner failure" },
      }),
    ).toBeOK();
    await refresh.click();
    const succeeded = outcome === "succeeded";
    await expect(
      card.getByText(succeeded ? "completed" : "failed", { exact: true }),
    ).toBeVisible();
    await card.getByRole("link", { name: id }).click();
    const detail = page.getByRole("region", { name: "Tool-call record" });
    await expect(
      detail.getByText(succeeded ? "executed" : "failed", { exact: true }),
    ).toBeVisible();
    expect(JSON.parse(await detail.locator("pre").innerText())).toEqual(input);
    await nav.getByRole("link", { name: "Overview" }).click();
    await page.locator(`a[href="#/tool-calls/${id}"]`).click();
    await expect(detail).toContainText("operator-e2e");
    await page.goto(`/app#/approvals/${approvalId}`);
    if (succeeded) {
      await expect(page.getByText(/Execution completed/)).toBeVisible();
    } else {
      await expect(page.getByRole("alert")).toContainText("Execution failed");
      await expect(page.getByText(/Execution completed/)).toHaveCount(0);
    }
    await expect(page.getByLabel("Decision actor")).toHaveCount(0);
  });
}

test("the token prompt trims, clears and scopes access to one tab, including restricted lists", async ({
  page,
  context,
}) => {
  const token = randomUUID();
  // Model scoped responses in the browser. Only synthetic data reaches the
  // loopback gateway and no credential is saved to the developer's profile.
  await context.route("**/v1/**", (route) => {
    const request = route.request();
    if (request.headers().authorization !== `Bearer ${token}`) {
      return route.fulfill({
        status: 401,
        json: { message: "Token required" },
      });
    }
    if (new URL(request.url()).pathname === "/v1/approvals/pending") {
      return route.fulfill({
        status: 403,
        json: { message: "Scope unavailable" },
      });
    }
    const headers = request.headers();
    delete headers.authorization;
    return route.continue({ headers });
  });
  await page.goto("/app#/approvals");
  const field = page.getByLabel("Access token", { exact: true });
  const submit = page.getByRole("button", { name: "Continue" });
  await expect(field).toHaveAttribute("type", "password");
  await field.fill("   ");
  await expect(submit).toBeDisabled();
  await field.fill("invalid-test-value");
  await submit.click();
  await expect
    .poll(() =>
      page.evaluate(() => sessionStorage.getItem("actionproxy.apiToken")),
    )
    .toBe("invalid-test-value");
  await expect(submit).toBeEnabled();
  await page.getByRole("button", { name: "Clear saved token" }).click();
  await expect(field).toHaveValue("");
  expect(
    await page.evaluate(() => sessionStorage.getItem("actionproxy.apiToken")),
  ).toBeNull();
  await field.fill(`  ${token}  `);
  await field.press("Enter");
  const warning = page.getByText(/This token cannot read approvals/);
  await expect(warning).toBeVisible();
  await expect(page.getByText("No approvals waiting")).toHaveCount(0);
  await page.reload();
  await expect(warning).toBeVisible();
  await page.getByRole("link", { name: "Overview" }).click();
  await expect(
    page.getByRole("link", { name: /Pending approvals/ }),
  ).toContainText("—");
  expect(await page.evaluate(() => JSON.stringify(localStorage))).not.toContain(
    token,
  );
  expect(page.url()).not.toContain(token);
  const newTab = await context.newPage();
  await newTab.goto("/app#/");
  await expect(
    newTab.getByRole("heading", { name: "Enter access token" }),
  ).toBeVisible();
  await newTab.close();
});

test("an interrupted SDK caller resumes the reviewed file write once and can reconcile its receipt", async ({
  page,
  baseURL,
}, testInfo) => {
  const client = new ActionProxyClient({ baseUrl: baseURL! });
  const file = testInfo.outputPath("example.md");
  const original = { fileName: "example.md", content: "Unreviewed text" };
  const reviewed = { ...original, content: "Approved ✓\nSecond line" };
  const action = {
    client,
    agentId: "file-example",
    requestedBy: "runner@example.test",
    reason: "Write the reviewed note",
    toolName: "local.write_note",
    idempotencyKey: randomUUID(),
    input: original,
    async execute(input: typeof original) {
      // Append makes a repeated callback observable. The fixture alone owns the path.
      await appendFile(file, input.content);
      return { bytes: Buffer.byteLength(input.content) };
    },
  };

  // The caller stops waiting, but the pending proposal survives.
  const timeout = await runExternalAction({
    ...action,
    wait: { timeoutMs: 0 },
  }).catch((error: unknown) => error);
  if (!(timeout instanceof ActionProxyWaitTimeoutError))
    throw new Error("Expected the SDK wait budget to expire", {
      cause: timeout,
    });
  const id = timeout.toolCallId;
  expect(await client.listExecutionAttempts(id)).toEqual([]);
  await page.goto("/app#/approvals");
  await page.getByRole("link").filter({ hasText: id }).click();
  await page.getByText("Technical details and integrity evidence").click();
  await page.getByLabel("Approved input JSON").fill(JSON.stringify(reviewed));
  await page.getByRole("button", { name: "Approve edited proposal" }).click();
  await expect(
    page.getByText(/waiting for the external runner's result/),
  ).toBeVisible();
  await expect(readFile(file)).rejects.toMatchObject({ code: "ENOENT" });

  const execution = await runExternalAction(action);
  const { grant } = execution.consumed;
  const digest = expect.stringMatching(/^[a-f0-9]{64}$/);
  expect(grant).toMatchObject({ inputHash: digest, receiptHash: digest });
  expect(execution.toolCall).toMatchObject({
    id,
    status: "executed",
    input: reviewed,
  });
  await expect(page.getByText(/Execution completed/)).toBeVisible();
  await expect(runExternalAction(action)).rejects.toBeInstanceOf(
    ActionProxyReplayError,
  );
  await expect(
    runExternalAction({ ...action, input: reviewed }),
  ).rejects.toMatchObject({ status: 409 });
  expect(await readFile(file, "utf8")).toBe(reviewed.content);
  expect(await client.listExecutionAttempts(id)).toMatchObject([
    {
      state: "succeeded",
      grantId: grant.id,
      inputHash: grant.inputHash,
    },
  ]);
  const response = await page.request.get(`/v1/receipts/${grant.receiptId}`);
  await expect(response).toBeOK();
  const { receipt } = await response.json();
  expect(receipt).toMatchObject({
    approvalId: expect.stringMatching(/\S/),
    reviewHash: digest,
    originalInputHash: digest,
    toolCallId: id,
    approvedInputHash: grant.inputHash,
    receiptHash: grant.receiptHash,
    outcome: {
      status: "succeeded",
      result: { bytes: Buffer.byteLength(reviewed.content) },
    },
  });
  expect(receipt.originalInputHash).not.toEqual(receipt.approvedInputHash);
  const { events } = await client.exportAuditEvents({ toolCallId: id });
  expect(
    events.filter((event) => event.type === "approval.approved"),
  ).toMatchObject([
    {
      approvalId: receipt.approvalId,
      data: {
        originalInput: original,
        editedInput: reviewed,
        approvedInputHash: receipt.approvedInputHash,
        originalInputHash: receipt.originalInputHash,
        reviewHash: receipt.reviewHash,
      },
    },
  ]);
  for (const type of [
    "execution_grant.consumed",
    "execution.attempt_dispatched",
    "receipt.outcome_recorded",
  ]) {
    expect(
      events.filter((event) => event.type === type),
      type,
    ).toHaveLength(1);
  }
});
