import { randomUUID } from "node:crypto";
import {
  expect,
  type Locator,
  type Page,
  test,
} from "./support/community-server";
import type { PolicyFile } from "../../src/types";

async function openPolicy(page: Page) {
  await page.goto("/app#/policy");
  const policy = page.getByRole("region", { name: "Policy", exact: true });
  await expect(policy.getByRole("button", { name: "Add rule" })).toBeEnabled();
  return policy;
}

async function readPolicy(page: Page): Promise<PolicyFile> {
  const response = await page.request.get("/v1/policy");
  expect(response.ok()).toBeTruthy();
  return response.json();
}

// Expanded details occupy a second row which may also contain the tool name.
function ruleRow(policy: Locator, tool: string) {
  return policy.getByRole("row").filter({
    has: policy.page().getByRole("button", { name: "Edit", exact: true }),
    hasText: tool,
  });
}

test("policy search, filters and exception details explain the bundled rules", async ({
  page,
}) => {
  const policy = await openPolicy(page);
  const search = policy.getByLabel("Search policy rules");
  const button = (name: string | RegExp) =>
    policy.getByRole("button", { name });
  const row = (tool: string) => ruleRow(policy, tool);
  await button("Collapse all").click();
  await expect(policy.getByRole("row")).toHaveCount(0);
  await button("Expand Financial").click();
  await expect(row("payments.issue_refund")).toBeVisible();
  await button("Collapse Financial").click();
  await expect(row("payments.issue_refund")).toHaveCount(0);
  await button("Expand all").click();
  await expect(row("docs.search")).toBeVisible();

  await search.fill("GMAIL.SEND_EMAIL");
  await expect(row("gmail.send_email").locator("mark")).toHaveText(
    "gmail.send_email",
  );
  await expect(row("docs.search")).toHaveCount(0);
  await button(/^Allowed/).click();
  await expect(policy.getByText(/No matching policy rules/)).toBeVisible();
  await button("Clear search").first().click();
  await expect(row("docs.search")).toBeVisible();
  await expect(row("gmail.send_email")).toHaveCount(0);
  await button(/^Needs approval/).click();
  await expect(row("gmail.send_email")).toBeVisible();
  await expect(row("dangerous.delete_customer")).toHaveCount(0);
  await button(/^Denied/).click();
  await expect(row("dangerous.delete_customer")).toBeVisible();
  await expect(row("gmail.send_email")).toHaveCount(0);
  await button(/^High risk/).click();
  await expect(row("payments.issue_refund")).toBeVisible();
  await expect(row("docs.search")).toHaveCount(0);

  await search.fill("docs.search");
  await button(/Show \d+ policy exception rows/).click();
  await expect(search).toHaveValue("");
  await expect(
    policy.getByText(/payments\.\* applies to matching tools except/),
  ).toBeVisible();
  await expect(row("docs.search")).toHaveCount(0);
  await row("payments.issue_refund")
    .getByRole("button", { name: "Details" })
    .click();
  await expect(
    policy.getByText(/Allow from none, organization_managed/),
  ).toHaveCount(0);
  await button(/^All\b/).click();
  await button(/^Exceptions/).click();
  await expect(
    policy.getByText(/Allow from none, organization_managed/),
  ).toBeVisible();
});

test("invalid, duplicate and cancelled rule drafts never replace the loaded policy", async ({
  page,
}) => {
  const original = await readPolicy(page);
  const policy = await openPolicy(page);
  const communication = policy.getByRole("region", { name: "Communication" });
  await communication.getByRole("button", { name: "New rule" }).click();
  const pattern = policy.getByLabel("Tool pattern");
  const save = policy.getByRole("button", { name: "Save rule" });
  await expect(pattern).toHaveValue("gmail.");
  await expect(pattern).toHaveAttribute("aria-invalid", "true");
  await expect(save).toBeDisabled();
  await pattern.clear();
  await expect(policy.getByText(/Add a tool pattern/)).toBeVisible();
  await expect(save).toBeDisabled();
  await pattern.fill("gmail.send_email");
  await expect(
    policy.getByText("Duplicate policy rule: gmail.send_email").first(),
  ).toBeVisible();
  await expect(save).toBeDisabled();
  await pattern.fill("gmail.read_fixture");
  const web = policy.getByRole("checkbox", { name: "Web UI" });
  await web.check();
  await expect(web).toBeChecked();
  await web.uncheck();
  await expect(save).toBeEnabled();
  await expect(
    policy.getByRole("button", { name: "Edit default" }),
  ).toBeDisabled();
  await policy.getByRole("button", { name: "Cancel" }).click();
  await expect(policy.getByText("gmail.read_fixture")).toHaveCount(0);

  await policy.getByRole("button", { name: "Edit default" }).click();
  await policy.getByLabel("Default approval").selectOption("deny");
  await policy.getByLabel("Default risk").fill("fixture");
  await policy.getByLabel("Default reason").fill("Testing an unsaved default");
  const simulator = policy.getByRole("region", { name: "Simulate policy" });
  await simulator.getByLabel("Tool name").fill("fixture.unmatched");
  await simulator.getByRole("button", { name: "Simulate" }).click();
  await expect(simulator.getByText("deny", { exact: true })).toBeVisible();
  await policy.getByRole("button", { name: "Cancel" }).click();
  await expect(simulator.getByText("deny", { exact: true })).toHaveCount(0);
  await simulator.getByRole("button", { name: "Simulate" }).click();
  await expect(
    simulator.getByText("require_approval", { exact: true }),
  ).toBeVisible();
  expect(await readPolicy(page)).toEqual(original);
});

test("policy simulator validates JSON, redacts conditions and clears stale results", async ({
  page,
}) => {
  const policy = await openPolicy(page);
  const simulator = policy.getByRole("region", { name: "Simulate policy" });
  const input = simulator.getByLabel("Input JSON");
  const metadata = simulator.getByLabel("Metadata JSON");
  const simulate = simulator.getByRole("button", { name: "Simulate" });
  const decision = simulator.getByText("require_approval", { exact: true });
  const calls = async () => {
    const response = await page.request.get(
      "/v1/tool-calls?toolName=payments.issue_refund",
    );
    expect(response.ok()).toBeTruthy();
    return (await response.json()).toolCalls;
  };
  const before = await calls();
  await simulator.getByLabel("Tool name").clear();
  await expect(simulate).toBeDisabled();
  await simulator.getByLabel("Tool name").fill("payments.issue_refund");
  await simulator.getByLabel("Reason").fill("Check the refund threshold");
  await input.fill('{"amount":50}');
  await metadata.fill("[]");
  await simulate.click();
  await expect(
    simulator.getByText("Metadata JSON must be an object."),
  ).toBeVisible();
  await metadata.fill("{}");
  await page.route(
    "**/v1/policy/simulate",
    (route) =>
      route.fulfill({ status: 503, json: { message: "Simulator offline" } }),
    { times: 1 },
  );
  await simulate.click();
  await expect(simulator.getByText(/Simulator offline/)).toBeVisible();
  await expect(decision).toHaveCount(0);
  await expect(input).toHaveValue('{"amount":50}');
  await simulate.click();
  await expect(
    simulator.getByText("payments.issue_refund", { exact: true }),
  ).toBeVisible();
  await expect(simulator.getByText("exact", { exact: true })).toBeVisible();
  await expect(simulator.getByText(/Simulator offline/)).toHaveCount(0);
  // At 50 the exact rule matches, but unverified content still requires review.
  await expect(decision).toBeVisible();
  await expect(simulator.locator("pre")).toContainText(
    '"actual": "[REDACTED]"',
  );
  await expect(simulator.locator("pre")).toContainText(
    '"expected": "[REDACTED]"',
  );
  await input.fill('{"amount":51}');
  await simulate.click();
  await expect(
    simulator.getByText("payments.*", { exact: true }),
  ).toBeVisible();
  await expect(simulator.getByText("exact -> wildcard")).toBeVisible();
  await expect(decision).toBeVisible();
  expect(await calls()).toEqual(before);
  await input.fill("{");
  await expect(decision).toHaveCount(0);
  await simulate.click();
  await expect(simulator.getByText("Input JSON is invalid.")).toBeVisible();
  await expect(decision).toHaveCount(0);
});

test("the simulator rejects duplicate amounts and overflowing metadata before sending", async ({
  page,
}) => {
  const policy = await openPolicy(page);
  const simulator = policy.getByRole("region", { name: "Simulate policy" });
  const simulate = simulator.getByRole("button", { name: "Simulate" });
  const input = simulator.getByLabel("Input JSON");
  const metadata = simulator.getByLabel("Metadata JSON");
  const sent: unknown[] = [];
  page.on("request", (request) => {
    if (request.url().endsWith("/v1/policy/simulate"))
      sent.push(request.postDataJSON());
  });
  await simulator.getByLabel("Tool name").fill("payments.issue_refund");
  await input.fill('{"amount":50,"amount":51}');
  await simulate.click();
  await expect(
    simulator.getByText("Input JSON contains duplicate keys."),
  ).toBeVisible();
  await input.clear();
  await metadata.fill('{"nested":{"value":1e400}}');
  await simulate.click();
  await expect(
    simulator.getByText("A number in the metadata is out of range."),
  ).toBeVisible();
  expect(sent).toHaveLength(0);
  await metadata.clear();
  await simulate.click();
  await expect(
    simulator.getByText("payments.*", { exact: true }),
  ).toBeVisible();
  expect(sent).toEqual([expect.objectContaining({ input: {} })]);
});

function holdRequest() {
  let release!: () => void;
  const wait = new Promise<void>((resolve) => {
    release = resolve;
  });
  return { release, wait };
}

test("policy save locks the submitted draft and keeps the saved rule visible until refresh", async ({
  page,
}) => {
  // Use synthetic revisions to hold each leg of the save independently.
  const original = await readPolicy(page);
  const write = holdRequest();
  const refresh = holdRequest();
  const nextWrite = holdRequest();
  let saved: PolicyFile | undefined;
  let revision = 0;
  let failRefresh = true;
  let failToolCalls = true;
  await page.route(/\/v1\/tool-calls\?limit=100$/u, (route) => {
    if (revision !== 2 || !failToolCalls) return route.continue();
    return route.fulfill({
      status: 503,
      json: { message: "Post-save dashboard refresh failed" },
    });
  });
  await page.route("**/v1/policy", async (route) => {
    const request = route.request();
    if (request.method() === "PUT") {
      await (revision === 0 ? write : nextWrite).wait;
      const next = request.postDataJSON();
      if (JSON.stringify(next) !== JSON.stringify(saved ?? original))
        revision++;
      saved = next;
      return route.fulfill({ json: { policy: saved } });
    }
    if (saved) await refresh.wait;
    if (revision === 2 && !failToolCalls && failRefresh) {
      return route.fulfill({
        status: 503,
        json: { message: "Refresh failed" },
      });
    }
    return route.fulfill({
      headers: { etag: `"${String(revision).padStart(64, "0")}"` },
      json: saved ?? original,
    });
  });
  const policy = await openPolicy(page);
  const button = (name: string) => policy.getByRole("button", { name });
  const tool = "fixture.held_write";
  try {
    await button("Add rule").click();
    await policy.getByLabel("Tool pattern").fill(tool);
    await button("Save rule").click();
    await expect(button("Save rule")).toBeDisabled();
    await expect(policy.getByLabel("Tool pattern")).toBeDisabled();
    await expect(
      policy.getByRole("combobox", { name: "Approval", exact: true }),
    ).toBeDisabled();
    await expect(
      policy.getByRole("checkbox", { name: "Web UI" }),
    ).toBeDisabled();
    const refreshRequested = page.waitForRequest(
      (request) =>
        Boolean(saved) &&
        request.method() === "GET" &&
        request.url().endsWith("/v1/policy"),
    );
    write.release();
    await refreshRequested;
    await expect(policy.getByText(/Policy saved/)).toBeVisible();
    await expect(button("Add rule")).toBeDisabled();
    await expect(ruleRow(policy, tool)).toBeVisible();
    refresh.release();
    await expect(button("Add rule")).toBeEnabled();
    await expect(ruleRow(policy, tool)).toBeVisible();

    await button("Edit default").click();
    await policy.getByLabel("Default reason").fill("Held default change");
    await button("Save default").click();
    await expect(button("Save default")).toBeDisabled();
    await expect(policy.getByLabel("Default reason")).toBeDisabled();
    await expect(policy.getByLabel("Default approval")).toBeDisabled();

    // Finish a refresh of the previous revision while the PUT is in flight.
    const refreshed = page.waitForResponse(
      (response) =>
        response.request().method() === "GET" &&
        response.url().endsWith("/v1/policy"),
    );
    await page.getByRole("button", { name: "Refresh gateway data" }).click();
    await refreshed;
    await expect(page.getByText("Refreshing gateway data…")).toBeHidden();
    nextWrite.release();
    await expect(
      page.getByText(/Post-save dashboard refresh failed/),
    ).toBeVisible();
    await expect(button("Edit default")).toBeDisabled();
    await expect(policy.getByText("Held default change")).toBeVisible();

    // A partial refresh without the full policy must also keep the saved draft.
    failToolCalls = false;
    await page.getByRole("button", { name: "Retry" }).click();
    await expect(
      page.getByText(/Post-save dashboard refresh failed/),
    ).toBeHidden();
    await expect(
      policy.getByText(/Editing is disabled until the full policy/),
    ).toBeVisible();
    await expect(button("Edit default")).toBeDisabled();
    await expect(policy.getByText("Held default change")).toBeVisible();
    failRefresh = false;
    await page.getByRole("button", { name: "Refresh gateway data" }).click();
    await expect(button("Edit default")).toBeEnabled();
    await expect(policy.getByText("Held default change")).toBeVisible();
    expect(saved?.tools[tool]?.approval).toBe("required");
    await button("Edit default").click();
    await button("Save default").click();
    await expect(button("Edit default")).toBeEnabled();
    expect(revision).toBe(2);
  } finally {
    write.release();
    refresh.release();
    nextWrite.release();
  }
});

test("a delayed simulation cannot answer for a different tool", async ({
  page,
}) => {
  const policy = await openPolicy(page);
  const simulator = policy.getByRole("region", { name: "Simulate policy" });
  const tool = simulator.getByLabel("Tool name");
  const simulate = simulator.getByRole("button", { name: "Simulate" });
  const hold = holdRequest();
  await page.route(
    "**/v1/policy/simulate",
    async (route) => {
      await hold.wait;
      await route.continue();
    },
    { times: 1 },
  );
  await tool.fill("docs.search");
  try {
    await simulate.click();
    await expect(
      simulator.getByRole("button", { name: "Simulating" }),
    ).toBeDisabled();
    await tool.fill("dangerous.delete_customer");
  } finally {
    hold.release();
  }
  await expect(simulate).toBeEnabled();
  await expect(simulator.getByText("allow", { exact: true })).toHaveCount(0);
  await simulate.click();
  await expect(simulator.getByText("deny", { exact: true })).toBeVisible();
});

test("a discovered MCP tool keeps its selected approvers and channel through reload and removal", async ({
  page,
}) => {
  const original = await readPolicy(page);
  const tool = "library.share";
  const created: string[] = [];
  async function create(
    kind: "user" | "group",
    displayName: string,
    enabled = true,
  ) {
    const path = `/v1/approvers/${kind}s`;
    const response = await page.request.post(path, {
      data: { displayName, enabled },
    });
    await expect(response).toBeOK();
    const { id } = (await response.json())[kind];
    created.push(`${path}/${id}`);
    return id as string;
  }
  // Only tool discovery is synthetic. The directory and policy writes use
  // the gateway, including validation of the exact user and group IDs.
  await page.route("/v1/integrations", async (route) => {
    const response = await route.fetch();
    const snapshot = await response.json();
    snapshot.downstreamToolSources = {
      mcpWrapper: {
        profiles: [
          {
            id: "library",
            displayName: "Library",
            discoveredTools: [
              {
                name: tool,
                profileId: "library",
                policyCoverage: { risk: "write" },
              },
            ],
          },
        ],
      },
    };
    await route.fulfill({ response, json: snapshot });
  });
  try {
    const group = await create("group", "Team leads");
    const user = await create("user", "Rowan");
    await create("user", "Former reviewer", false);
    const policy = await openPolicy(page);
    const checkbox = (name: string) => policy.getByRole("checkbox", { name });
    const save = policy.getByRole("button", { name: "Save rule" });
    await policy
      .getByRole("button", { name: `Require approval ${tool}` })
      .click();
    await expect(policy.getByLabel("Tool pattern")).toHaveValue(tool);
    await expect(policy.getByLabel("Risk", { exact: true })).toHaveValue(
      "write",
    );
    await expect(checkbox("Former reviewer")).toBeDisabled();
    const selected = ["Rowan", "Team leads", "Web UI"];
    for (const name of selected) await checkbox(name).check();
    await save.click();
    await expect(policy.getByText(/Policy saved/)).toBeVisible();
    const stored = (await readPolicy(page)).tools[tool];
    expect(stored).toMatchObject({
      approval: "required",
      approvers: { groups: [group], users: [user] },
      notify: { channels: ["web.default"] },
    });
    await page.reload();
    await expect(
      policy.getByRole("button", { name: `Rule exists ${tool}` }),
    ).toBeDisabled();
    await ruleRow(policy, tool).getByRole("button", { name: "Edit" }).click();
    for (const name of selected) {
      await expect(checkbox(name)).toBeChecked();
      await checkbox(name).uncheck();
    }
    await save.click();
    await expect(policy.getByText(/Policy saved/)).toBeVisible();
    const { approvers, notify, ...rest } = stored!;
    expect((await readPolicy(page)).tools[tool]).toEqual(rest);
  } finally {
    if ((await readPolicy(page)).tools[tool]) {
      await expect(
        await page.request.put("/v1/policy", { data: original }),
      ).toBeOK();
    }
    for (const path of created.reverse()) {
      await expect(await page.request.delete(path)).toBeOK();
    }
  }
});

test("a detected tool can be covered, edited and removed without rewriting prior decisions", async ({
  page,
}) => {
  // Playwright starts a disposable gateway with a private copy of the YAML.
  const original = await readPolicy(page);
  const toolName = `fixture.read_${randomUUID()}`;
  const pending = new Set<string>();
  const submit = async () => {
    const response = await page.request.post("/v1/tool-calls", {
      data: {
        agentId: "policy-fixture",
        input: { noteId: "fixture" },
        metadata: { actionproxyExecution: "external" },
        reason: "Review synthetic note access",
        toolName,
      },
    });
    expect(response.ok()).toBeTruthy();
    const record = await response.json();
    if (record.approval) pending.add(record.approval.id);
    return record;
  };
  try {
    const initial = await submit();
    expect(initial).toMatchObject({
      decision: "require_approval",
      status: "pending_approval",
    });
    const policy = await openPolicy(page);
    const button = (name: string | RegExp) =>
      policy.getByRole("button", { name });
    const observation = policy
      .getByRole("article")
      .filter({ hasText: toolName });
    await button(/^Needs review/).click();
    await expect(observation).toBeVisible();
    await button(/^All\b/).click();
    await button("Add rule").click();
    await policy.getByLabel("Tool pattern").fill(toolName);
    const approval = policy.getByRole("combobox", {
      name: "Approval",
      exact: true,
    });
    await approval.selectOption("deny");
    await policy.getByLabel("Risk", { exact: true }).fill("restricted");
    await policy
      .locator("form")
      .filter({ has: page.getByLabel("Tool pattern") })
      .getByLabel("Reason", { exact: true })
      .fill("Restrict note access");
    await button("Save rule").click();
    await expect(policy.getByText(/Policy saved/)).toBeVisible();
    await page.reload();
    const row = ruleRow(policy, toolName);
    await expect(row).toContainText("Restrict note access");
    await expect(row).toContainText("restricted");
    await expect(observation).toHaveCount(0);
    await row.getByRole("button", { name: "Details" }).click();
    await expect(observation).toContainText(`Covered by ${toolName}.`);
    await expect(observation).toContainText("resolved");
    const denied = await submit();
    expect(denied).toMatchObject({ decision: "deny", status: "blocked" });
    const trace = await page.request.get(
      `/v1/tool-calls/${initial.id}/decision-trace`,
    );
    expect(await trace.json()).toMatchObject({
      decision: "require_approval",
      matchedRule: "default",
      policyVersionHash: initial.toolCall.policyVersionHash,
    });
    await row.getByRole("button", { name: "Details" }).click();
    const edit = row.getByRole("button", { name: "Edit" });
    await edit.click();
    await approval.selectOption("required");
    await button("Save rule").click();
    await expect(policy.getByText(/Policy saved/)).toBeVisible();
    await expect(row).toContainText("Require approval");
    expect(await submit()).toMatchObject({
      decision: "require_approval",
      status: "pending_approval",
      toolCall: { decisionTrace: { matchedRule: toolName } },
    });
    await edit.click();
    await button("Delete rule").click();
    await expect(policy.getByText(/Policy saved/)).toBeVisible();
    await expect(row).toHaveCount(0);
    await expect(observation).toBeVisible();
    expect(await readPolicy(page)).toEqual(original);
  } finally {
    if ((await readPolicy(page)).tools[toolName]) {
      const reset = await page.request.put("/v1/policy", { data: original });
      expect(reset.ok()).toBeTruthy();
    }
    for (const id of pending) {
      const rejected = await page.request.post(`/v1/approvals/${id}/reject`, {
        data: { rejectedBy: "e2e@example.test", reason: "Finish policy test" },
      });
      expect(rejected.ok()).toBeTruthy();
    }
  }
});
