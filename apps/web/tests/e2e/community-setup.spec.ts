import { expect, test, type Page } from "./support/community-server";
import type { IntegrationStatusResponse } from "../../src/types";

test("setup links show current channels, approvers and discovered MCP tools", async ({
  page,
}) => {
  await page.goto("/app#/");
  const mcp = page.getByRole("link", { name: /Generic MCP wrapper/ });
  await expect(mcp).toContainText("Create a profile");
  await mcp.click();
  await expect(page).toHaveURL(/#\/integrations$/u);
  const channels = page.getByRole("region", { name: "Approval channels" });
  const approvers = page.getByRole("region", { name: "Approvers" });
  await expect(channels.getByRole("article")).toHaveCount(4);
  await expect(
    channels.getByRole("article").filter({ hasText: "Web UI" }),
  ).toContainText("ready");
  await expect(approvers).toContainText("No explicit approver directory");
  const summary = page
    .locator("summary")
    .filter({ hasText: "Downstream MCP wrapper" });
  await summary.press("Enter");
  await expect(page.getByText("No MCP profiles")).toBeVisible();

  // Only the status responses change. No provider account or downstream
  // process is needed to exercise operator refresh and navigation.
  const snapshot = await integrations(page);
  await page.route("**/v1/integrations", (route) =>
    route.fulfill({
      json: {
        ...snapshot,
        approvalChannels: {
          items: snapshot.approvalChannels!.items.map((channel) =>
            channel.provider === "telegram"
              ? { ...channel, enabled: true, status: "ready" }
              : channel,
          ),
        },
        downstreamToolSources: {
          mcpWrapper: {
            profiles: [
              {
                id: "kb",
                name: "Support library",
                server: { command: "example-library" },
                discoveredTools: [{ name: "lookup" }, { name: "read" }],
              },
            ],
          },
        },
      },
    }),
  );
  await page.route("**/v1/approvers", (route) =>
    route.fulfill({
      json: {
        groups: [],
        users: [
          { id: "one", displayName: "Dana", email: "dana@example.test" },
          { id: "two", displayName: "Robin" },
        ],
      },
    }),
  );
  await page.getByRole("button", { name: "Refresh gateway data" }).click();
  await expect(approvers.getByRole("listitem")).toHaveText([
    "Dana · dana@example.test",
    "Robin",
  ]);
  await expect(
    channels.getByRole("article").filter({ hasText: "Telegram approvals" }),
  ).toContainText("ready");
  const profile = page
    .getByRole("article")
    .filter({ hasText: "Support library" });
  await expect(profile).toContainText("example-library");
  await expect(profile).toContainText("2 discovered tools");
  await summary.press("Space");
  await expect(profile).toBeHidden();
  await page.getByRole("link", { name: "Overview" }).click();
  await expect(mcp).toContainText("1 profile configured");
  const entry = page.getByRole("link", { name: /Approval channels/ });
  await expect(entry).toContainText("2 channels ready");
  await entry.click();
  await expect(channels).toBeVisible();
});

const tools = [
  {
    name: "Docs",
    fields: { "Collection name": "Billing help", Owner: "help@example.test" },
  },
  {
    name: "Gmail",
    fields: {
      "Sender email": "agent@example.test",
      "Recipient domain": "example.test",
    },
  },
  {
    name: "Jira",
    fields: { "Site URL": "https://jira.example.test", "Project key": "OPS" },
  },
  {
    name: "Salesforce",
    fields: {
      "Instance URL": "https://crm.example.test",
      "Default stage": "New",
    },
  },
] as const;

async function integrations(page: Page): Promise<IntegrationStatusResponse> {
  const response = await page.request.get("/v1/integrations");
  expect(response.ok()).toBe(true);
  return response.json();
}

test("local mock settings survive a failed save, independent edits and reload", async ({
  page,
}) => {
  const initial = (await integrations(page)).localDemoTools!;
  expect(initial).toHaveLength(tools.length);
  await page.goto("/app#/integrations");
  const summary = page
    .locator("summary")
    .filter({ hasText: "Local mock demo tools" });
  const panel = page.getByRole("region", { name: "Local mock demo tools" });
  await summary.click();
  await expect(panel.getByRole("heading", { level: 3 })).toHaveText(
    tools.map(({ name }) => name),
  );
  const toggle = (name: string) =>
    panel.getByRole("checkbox", { name: `Enable ${name}` });
  const input = (name: string, label: string) =>
    panel.getByRole("textbox", { name: `${name} ${label}`, exact: true });
  const save = (name: string) =>
    panel.getByRole("button", { name: `Save ${name}` });

  for (const { name, fields } of tools) {
    await toggle(name).check();
    await input(name, "display name").fill(`Local ${name}`);
    for (const [label, value] of Object.entries(fields)) {
      await input(name, label).fill(value);
    }
  }
  await page.route(
    "**/v1/integrations/tools/docs",
    (route) =>
      route.fulfill({
        status: 503,
        json: { message: "Settings store unavailable" },
      }),
    { times: 1 },
  );
  try {
    await save("Docs").click();
    await expect(page.getByRole("alert")).toContainText(
      "Settings store unavailable",
    );
    await expect(panel.getByText(/setup saved/)).toHaveCount(0);
    await page.getByRole("button", { name: "Dismiss", exact: true }).click();
    await expect(page.getByRole("alert")).toHaveCount(0);
    expect((await integrations(page)).localDemoTools).toEqual(initial);
    await expect(input("Docs", "Collection name")).toHaveValue("Billing help");

    for (const { name } of tools) {
      await save(name).click();
      await expect(
        panel.getByText(`${name} setup saved. Status: Ready.`),
      ).toBeVisible();
      await expect(page.getByRole("alert")).toHaveCount(0);
      await expect(input("Salesforce", "Default stage")).toHaveValue("New");
    }
    await page.reload();
    await summary.click();
    for (const { name, fields } of tools) {
      await expect(toggle(name)).toBeChecked();
      await expect(input(name, "display name")).toHaveValue(`Local ${name}`);
      for (const [label, value] of Object.entries(fields)) {
        await expect(input(name, label)).toHaveValue(value);
      }
    }
    const path = test.info().outputPath("reloaded-mock-settings.png");
    await panel.screenshot({ path, animations: "disabled" });
    await test.info().attach("reloaded-mock-settings", {
      path,
      contentType: "image/png",
    });
    await toggle("Docs").uncheck();
    await save("Docs").click();
    await expect(
      panel.getByText("Docs setup saved. Status: Partial."),
    ).toBeVisible();
    await input("Docs", "Collection name").clear();
    await input("Docs", "Owner").clear();
    await save("Docs").click();
    await expect(
      panel.getByText("Docs setup saved. Status: Disabled."),
    ).toBeVisible();
    expect(
      (await integrations(page)).localDemoTools?.find(
        ({ id }) => id === "docs",
      ),
    ).toMatchObject({ enabled: false, status: "disabled" });
  } finally {
    for (const { id, displayName, enabled, fields } of initial) {
      const response = await page.request.put(`/v1/integrations/tools/${id}`, {
        data: {
          displayName,
          enabled,
          values: Object.fromEntries(
            fields.map(({ key, value }) => [key, value ?? ""]),
          ),
        },
      });
      expect(response.ok()).toBe(true);
    }
  }
});
