import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import type {
  ApprovalChannelStatus,
  ApprovalRecord,
  DashboardData,
  ToolCallRecord,
  ToolIntegrationStatus,
} from "../types";
import { Dashboard } from "./Dashboard";

afterEach(() => {
  cleanup();
  window.localStorage.clear();
  window.location.hash = "#/";
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("Community mock tool settings", () => {
  const docs: ToolIntegrationStatus = {
    description: "Local search",
    displayName: "Docs",
    enabled: false,
    fields: [{ key: "owner", label: "Owner", value: "Support" }],
    id: "docs",
    mode: "mock",
    name: "Docs",
    status: "partial",
    tools: ["docs.search"],
  };

  const enabledDocs: ToolIntegrationStatus = {
    ...docs,
    enabled: true,
    status: "ready",
  };

  const jira: ToolIntegrationStatus = {
    ...docs,
    id: "jira",
    name: "Jira",
    displayName: "Jira",
    description: "Local issues",
    fields: [],
    status: "disabled",
    tools: ["jira.create_issue"],
  };

  function settings(tool: ToolIntegrationStatus, onRefresh: () => void) {
    return (
      <Dashboard
        data={{
          ...data,
          integrations: { mcpWrapper: { profiles: [] }, tools: [jira, tool] },
        }}
        loading={false}
        onRefresh={onRefresh}
      />
    );
  }

  it("keeps the last saved toggle while the dashboard refresh is pending", async () => {
    window.location.hash = "#/integrations";
    const user = userEvent.setup();
    let finishRefresh!: () => void;
    const pending = new Promise<void>((resolve) => (finishRefresh = resolve));
    const onRefresh = vi.fn(() => pending);
    vi.stubGlobal("fetch", async () => jsonResponse({ integration: docs }));
    render(settings(enabledDocs, onRefresh));
    await user.click(screen.getByText("Local mock demo tools"));
    const toggle = screen.getByLabelText("Enable Docs");
    await user.click(toggle);
    await user.click(screen.getByRole("button", { name: "Save Docs" }));
    await waitFor(() => expect(onRefresh).toHaveBeenCalledOnce());
    try {
      expect(toggle).not.toBeChecked();
      await user.clear(screen.getByLabelText("Docs Owner"));
      expect(toggle).not.toBeChecked();
    } finally {
      finishRefresh();
    }
  });

  it("blocks duplicate saves for only the pending card and keeps later edits", async () => {
    window.location.hash = "#/integrations";
    const user = userEvent.setup();
    const onRefresh = vi.fn();
    let reply!: (response: Response) => void;
    const pending = new Promise<Response>((resolve) => (reply = resolve));
    const fetchMock = vi.fn(() => pending);
    vi.stubGlobal("fetch", fetchMock);
    const { rerender } = render(settings(enabledDocs, onRefresh));
    await user.click(screen.getByText("Local mock demo tools"));
    await user.click(screen.getByLabelText("Enable Docs"));
    const save = screen.getByRole("button", { name: "Save Docs" });
    await user.click(save);
    await user.click(save);
    expect(fetchMock).toHaveBeenCalledOnce();
    expect(save).toBeDisabled();
    expect(screen.getByRole("button", { name: "Save Jira" })).toBeEnabled();
    const owner = screen.getByLabelText("Docs Owner");
    await user.type(owner, " draft");
    reply(jsonResponse({ integration: docs }));
    await waitFor(() => expect(save).toBeEnabled());
    expect(onRefresh).toHaveBeenCalledOnce();
    expect(owner).toHaveValue("Support draft");
    rerender(settings(docs, onRefresh));
    expect(owner).toHaveValue("Support draft");
    expect(screen.queryByText(/Docs setup saved/)).toBeNull();
  });

  it("uses legacy tools only when the local mock catalog is absent", async () => {
    window.location.hash = "#/integrations";
    const legacy = { mcpWrapper: { profiles: [] }, tools: [docs] };
    const { rerender } = render(
      <Dashboard
        data={{ ...data, integrations: legacy }}
        loading={false}
        onRefresh={vi.fn()}
      />,
    );
    await userEvent.click(screen.getByText("Local mock demo tools"));
    expect(screen.getByText("docs.search")).toBeVisible();
    expect(screen.getByText("Partial")).toBeVisible();
    rerender(
      <Dashboard
        data={{ ...data, integrations: { ...legacy, localDemoTools: [] } }}
        loading={false}
        onRefresh={vi.fn()}
      />,
    );
    expect(
      screen.getByText("No local mock demo tools are available."),
    ).toBeVisible();
    expect(screen.queryByRole("button", { name: "Save Docs" })).toBeNull();
  });

  it("lets operators dismiss a failed save without losing edits or replaying the request", async () => {
    window.location.hash = "#/integrations";
    const user = userEvent.setup();
    const onRefresh = vi.fn();
    const fetchMock = vi.fn(
      async () =>
        new Response(
          JSON.stringify({ message: "Settings store unavailable" }),
          {
            status: 503,
          },
        ),
    );
    vi.stubGlobal("fetch", fetchMock);
    render(settings(docs, onRefresh));
    await user.click(screen.getByText("Local mock demo tools"));
    await user.type(screen.getByLabelText("Docs display name"), " draft");
    await user.click(screen.getByRole("button", { name: "Save Docs" }));
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("Settings store unavailable");
    await user.click(within(alert).getByRole("button", { name: "Dismiss" }));
    expect(screen.queryByRole("alert")).toBeNull();
    expect(screen.getByRole("button", { name: "Save Docs" })).toBeEnabled();
    expect(screen.getByLabelText("Docs display name")).toHaveValue(
      "Docs draft",
    );
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(onRefresh).not.toHaveBeenCalled();
  });

  it("counts only ready channels and updates the overview for multiple channels", () => {
    window.location.hash = "#/";
    const web: ApprovalChannelStatus = {
      default: true,
      description: "Local approvals",
      displayName: "Web UI",
      enabled: true,
      id: "web.default",
      provider: "web",
      status: "ready",
    };
    const dashboard = (status: ApprovalChannelStatus["status"]) => (
      <Dashboard
        data={{
          ...data,
          integrations: {
            mcpWrapper: { profiles: [] },
            tools: [],
            approvalChannels: {
              items: [
                web,
                { ...web, id: "email.default", provider: "email", status },
              ],
            },
          },
        }}
        loading={false}
        onRefresh={vi.fn()}
      />
    );
    const { rerender } = render(dashboard("partial"));
    const link = screen.getByRole("link", { name: /Approval channels/ });
    expect(link).toHaveTextContent("1 channel ready.");
    rerender(dashboard("ready"));
    expect(link).toHaveTextContent("2 channels ready.");
  });

  it("refreshes clean cards while keeping other drafts and saving the latest values", async () => {
    window.location.hash = "#/integrations";
    const user = userEvent.setup();
    const onRefresh = vi.fn();
    const dashboard = (displayName: string) =>
      settings({ ...docs, displayName }, onRefresh);
    const { rerender } = render(dashboard("Original"));
    await user.click(screen.getByText("Local mock demo tools"));
    const label = screen.getByLabelText("Docs display name");
    await user.type(screen.getByLabelText("Jira display name"), " draft");
    rerender(dashboard("Knowledge base"));
    expect(label).toHaveValue("Knowledge base");
    expect(screen.getByLabelText("Jira display name")).toHaveValue(
      "Jira draft",
    );
    await user.click(screen.getByLabelText("Enable Docs"));
    await user.type(screen.getByLabelText("Docs Owner"), " team ");
    rerender(dashboard("Snapshot from another operator"));
    expect(label).toHaveValue("Knowledge base");
    const fetchMock = vi.fn(async (_url: string, _init?: RequestInit) =>
      jsonResponse({
        integration: {
          ...docs,
          enabled: true,
          displayName: "Knowledge base",
          fields: [{ key: "owner", label: "Owner", value: "Support team" }],
          status: "ready",
        },
      }),
    );
    vi.stubGlobal("fetch", fetchMock);
    await user.click(screen.getByRole("button", { name: "Save Docs" }));
    await waitFor(() => expect(onRefresh).toHaveBeenCalledTimes(1));
    expect(fetchMock).toHaveBeenCalledExactlyOnceWith(
      "/v1/integrations/tools/docs",
      expect.objectContaining({ method: "PUT" }),
    );
    expect(JSON.parse(String(fetchMock.mock.calls[0]?.[1]?.body))).toEqual({
      displayName: "Knowledge base",
      enabled: true,
      values: { owner: "Support team " },
    });
    expect(screen.getByLabelText("Docs Owner")).toHaveValue("Support team");
    expect(screen.getByLabelText("Jira display name")).toHaveValue(
      "Jira draft",
    );
    expect(screen.getByText(/Docs setup saved/)).toBeVisible();
    await user.click(screen.getByLabelText("Enable Jira"));
    expect(screen.queryByText(/Docs setup saved/)).toBeNull();
  });
});

describe("fixed Community dashboard", () => {
  it("matches the audit export scope even when another call references the selected ID", () => {
    window.location.hash = "#/audit";
    const selected = auditEvent("one", "approval.approved", "call-abc");
    const related = auditEvent("two", "approval.rejected", "call-def");
    related.data = { parentCall: "call-abc" };
    render(
      <Dashboard
        data={{ ...data, auditEvents: [selected, related] }}
        loading={false}
        onRefresh={vi.fn()}
      />,
    );
    fireEvent.change(screen.getByRole("textbox", { name: "Audit search" }), {
      target: { value: "call-abc" },
    });
    expect(screen.getAllByRole("article")).toHaveLength(1);
    expect(screen.queryByText("call-def")).toBeNull();
  });

  it("shows only known gateway state while a deep-linked review loads", async () => {
    const record = emailApprovalRecord();
    vi.stubGlobal("fetch", async () =>
      jsonResponse(emailApprovalReview(record, "fresh")),
    );
    window.location.hash = "#/approvals/approval_email";
    const { rerender } = render(
      <Dashboard
        data={{ ...data, health: null, policy: null }}
        loading
        snapshotState="loading"
        onRefresh={vi.fn()}
      />,
    );
    expect(await screen.findByText("customer@example.com")).toBeVisible();
    const header = screen.getByRole("banner");
    expect(header).toHaveTextContent("Checking gateway");
    expect(header).not.toHaveTextContent(/unavailable|offline|0 pending/i);
    rerender(
      <Dashboard
        data={emailApprovalDashboardData()}
        loading={false}
        onRefresh={vi.fn()}
      />,
    );
    expect(header).toHaveTextContent("1 pending");
    expect(within(header).getAllByText(/server online/i)).toHaveLength(1);
    rerender(
      <Dashboard
        data={{ ...data, restrictedSections: ["approvals"] }}
        loading={false}
        onRefresh={vi.fn()}
      />,
    );
    expect(header).not.toHaveTextContent("0 pending");
  });

  it("connects the demo to an actionable real-file recipe and existing adapters", () => {
    window.location.hash = "#/connect";
    render(<Dashboard data={data} loading={false} onRefresh={vi.fn()} />);
    expect(
      screen.getByRole("heading", { name: "Connect your first real tool" }),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("link", { name: "Download the approved-file example" }),
    ).toHaveAttribute(
      "href",
      "https://actionproxy.com/examples/approved-file.tar.gz",
    );
    expect(
      screen.getByRole("link", { name: "SHA-256 checksum" }),
    ).toHaveAttribute(
      "href",
      "https://actionproxy.com/examples/approved-file.sha256",
    );
    expect(
      screen.getByRole("link", { name: /JavaScript and HTTP adoption guide/ }),
    ).toHaveAttribute(
      "href",
      "https://github.com/ActionProxy/actionproxy/blob/main/docs/ADOPTING.md",
    );
    expect(
      screen.getByText(/node approved-file.mjs --gateway/),
    ).toHaveTextContent("npm ci --ignore-scripts");
    expect(
      screen.getByRole("link", { name: /Open Pending approvals/ }),
    ).toHaveAttribute("href", "#/approvals");
    expect(screen.getByRole("link", { name: /Open Audit/ })).toHaveAttribute(
      "href",
      "#/audit",
    );
    expect(
      screen.getByRole("link", { name: /Connect an existing MCP server/ }),
    ).toHaveAttribute(
      "href",
      expect.stringContaining("/main/packages/mcp-wrapper/README.md"),
    );
  });
  it("exposes only the seven Community surfaces and a real not-found route", async () => {
    const { rerender } = render(
      <Dashboard data={data} loading={false} onRefresh={vi.fn()} />,
    );
    const nav = screen.getByRole("navigation", { name: "Admin view" });

    expect(within(nav).getAllByRole("link")).toHaveLength(7);
    expect(
      within(nav).queryByRole("link", { name: /agents/i }),
    ).not.toBeInTheDocument();
    expect(
      screen.getByRole("heading", { name: "Run the lifecycle" }),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("heading", { name: "Connect an agent or host" }),
    ).toBeInTheDocument();
    const hardening = screen
      .getByRole("heading", { name: "Harden self-hosting" })
      .closest("section");
    expect(hardening).not.toBeNull();
    expect(
      within(hardening!).getByRole("link", { name: /Durable storage/ }),
    ).toBeInTheDocument();
    expect(
      within(hardening!).getByRole("link", { name: /^Authentication/ }),
    ).toBeInTheDocument();
    expect(
      within(hardening!).getByRole("link", { name: /Approval channels/ }),
    ).toBeInTheDocument();
    expect(
      within(hardening!).getByRole("link", { name: /Audit verification/ }),
    ).toBeInTheDocument();

    window.location.hash = "#/agents";
    window.dispatchEvent(new HashChangeEvent("hashchange"));
    rerender(<Dashboard data={data} loading={false} onRefresh={vi.fn()} />);

    expect(
      await screen.findByRole("heading", { name: "Page not found" }),
    ).toBeInTheDocument();
    expect(document.querySelector(".not-found-panel p")).toHaveTextContent(
      "The Community console has no #/agents view.",
    );
  });

  it("starts with a focused local journey and lets the user choose ChatGPT", async () => {
    const user = userEvent.setup();
    window.location.hash = "#/demo";
    render(<Dashboard data={data} loading={false} onRefresh={vi.fn()} />);

    expect(
      screen.getByRole("heading", {
        name: "See ActionProxy control a tool call",
      }),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("heading", { name: "Local lifecycle proof" }),
    ).toBeInTheDocument();
    expect(
      screen.queryByRole("heading", { name: "Connect ChatGPT" }),
    ).not.toBeInTheDocument();
    expect(
      screen.getByRole("link", { name: /Run the local proof/ }),
    ).toHaveAttribute("href", "#/demo?journey=local");

    await user.click(screen.getByRole("link", { name: /Connect ChatGPT/ }));
    const tunnel = await screen.findByRole("heading", {
      name: "Connect ChatGPT",
    });
    const tunnelPanel = tunnel.closest("section");
    expect(tunnelPanel).not.toBeNull();
    expect(
      screen.queryByRole("heading", { name: "Local lifecycle proof" }),
    ).not.toBeInTheDocument();
    expect(tunnelPanel).toHaveTextContent("./actionproxy chatgpt");
    expect(tunnelPanel).toHaveTextContent("Setup not checked");
    expect(tunnelPanel).toHaveTextContent(
      "Installation happens only after you choose I in Terminal or explicitly run the local install command.",
    );
    expect(tunnelPanel).toHaveTextContent(
      "This browser cannot install software or start processes",
    );
    expect(tunnelPanel).toHaveTextContent("./actionproxy doctor --chatgpt");
    expect(tunnelPanel).toHaveTextContent(
      "performs no ActionProxy state mutation or download",
    );
    expect(tunnelPanel).toHaveTextContent("./actionproxy tunnel-client remove");
    expect(
      within(tunnelPanel!).getByRole("button", {
        name: "Copy allowed search prompt",
      }),
    ).toBeDisabled();
    expect(
      within(tunnelPanel!)
        .getByRole("list", {
          name: "ChatGPT Quickstart progress",
        })
        .querySelector('[aria-current="step"]'),
    ).toHaveTextContent("Local gateway");
    await user.click(
      within(tunnelPanel!).getByText(
        "Access requirements and exact mock tools",
      ),
    );
    expect(
      within(tunnelPanel!).getByRole("heading", {
        name: "Confirm access first",
      }),
    ).toBeInTheDocument();
    expect(tunnelPanel).toHaveTextContent(
      "ChatGPT workspace access and OpenAI Platform tunnel permissions are separate",
    );
    expect(tunnelPanel).toHaveTextContent("target ChatGPT workspace");
    expect(
      within(tunnelPanel!).getByRole("heading", {
        name: "Exactly three mock tools",
      }),
    ).toBeInTheDocument();
    for (const tool of [
      "docs.search",
      "gmail.send_email",
      "dangerous.delete_customer",
    ]) {
      expect(within(tunnelPanel!).getByText(tool)).toBeInTheDocument();
    }
    expect(
      within(tunnelPanel!).getByRole("link", {
        name: /ChatGPT app settings/,
      }),
    ).toHaveAttribute("href", "https://chatgpt.com/plugins");
    expect(
      within(tunnelPanel!).getByRole("link", {
        name: /Latest public tunnel-client release/,
      }),
    ).toHaveAttribute(
      "href",
      "https://github.com/openai/tunnel-client/releases/latest",
    );
    await user.click(within(tunnelPanel!).getByText("Manual tunnel setup"));
    expect(tunnelPanel).toHaveTextContent(
      "prefer to install tunnel-client yourself",
    );
    expect(tunnelPanel).toHaveTextContent(
      "External setup links reviewed 2026-08-03.",
    );
    expect(
      within(tunnelPanel!).queryByLabelText(/runtime key/i),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByRole("heading", { name: /manual mcp action catalog/i }),
    ).not.toBeInTheDocument();
  });

  it("drops a local companion session when switching to the ChatGPT journey", async () => {
    const user = userEvent.setup();
    const sessionId = "123e4567-e89b-42d3-a456-426614174000";
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        jsonResponse({
          approvalTimeoutMs: 300_000,
          checks: [
            { id: "gateway", state: "pass" },
            { id: "storage", state: "pass" },
          ],
          journey: "local",
          schemaVersion: "actionproxy.quickstart.v1",
          sessionId,
          setupStage: "gateway_ready",
          startedAt: "2026-08-02T08:00:00.000Z",
          updatedAt: "2026-08-02T08:00:01.000Z",
        }),
      ),
    );
    window.location.hash = `#/demo?journey=local&session=${sessionId}`;
    render(<Dashboard data={data} loading={false} onRefresh={vi.fn()} />);

    expect(
      screen.getByRole("link", { name: /Run the local proof/ }),
    ).toHaveAttribute("href", `#/demo?journey=local&session=${sessionId}`);
    const chatGptLink = screen.getByRole("link", {
      name: /Connect ChatGPT/,
    });
    expect(chatGptLink).toHaveAttribute("href", "#/demo?journey=chatgpt");
    await user.click(chatGptLink);

    expect(window.location.hash).toBe("#/demo?journey=chatgpt");
    const tunnelPanel = (
      await screen.findByRole("heading", { name: "Connect ChatGPT" })
    ).closest("section");
    expect(tunnelPanel).toHaveTextContent("./actionproxy chatgpt");
    expect(tunnelPanel).toHaveTextContent("Setup not checked");
  });

  it("rejects a mismatched local status on a manual ChatGPT deep link", async () => {
    const sessionId = "123e4567-e89b-42d3-a456-426614174000";
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        jsonResponse({
          approvalTimeoutMs: 300_000,
          checks: [{ id: "gateway", state: "pass" }],
          journey: "local",
          schemaVersion: "actionproxy.quickstart.v1",
          sessionId,
          setupStage: "gateway_ready",
          startedAt: "2026-08-02T08:00:00.000Z",
          updatedAt: "2026-08-02T08:00:01.000Z",
        }),
      ),
    );
    window.location.hash = `#/demo?journey=chatgpt&session=${sessionId}`;
    render(<Dashboard data={data} loading={false} onRefresh={vi.fn()} />);

    expect(
      await screen.findByText(/belongs to a different Quickstart journey/u),
    ).toBeInTheDocument();
    expect(screen.getAllByText("./actionproxy chatgpt").length).toBeGreaterThan(
      0,
    );
    expect(
      screen.queryByRole("heading", { name: "Secure tunnel ready" }),
    ).not.toBeInTheDocument();
  });

  it("uses companion status to scope a deep-linked ChatGPT proof session", async () => {
    const user = userEvent.setup();
    const writeText = vi.fn().mockResolvedValue(undefined);
    vi.stubGlobal("navigator", { clipboard: { writeText } });
    const sessionId = "123e4567-e89b-42d3-a456-426614174000";
    const fetchMock = vi.fn(
      async () =>
        new Response(
          JSON.stringify({
            approvalTimeoutMs: 300_000,
            checks: [
              { id: "gateway", state: "pass" },
              { id: "tunnel_readiness", state: "pass" },
            ],
            journey: "chatgpt",
            schemaVersion: "actionproxy.quickstart.v1",
            sessionId,
            setupDetails: {
              composeVersion: "2.35.1",
              dockerVersion: "28.1.1",
              nodeVersion: "24.11.0",
              port: 18787,
              projectName: "actionproxy-first-run-0123456789",
              runtimeKeyExcludedFromDocker: true,
            },
            setupStage: "tunnel_ready",
            startedAt: "2026-08-02T08:00:00.000Z",
            tunnelUiUrl: "http://127.0.0.1:4040",
            updatedAt: "2026-08-02T08:00:01.000Z",
          }),
          { headers: { "content-type": "application/json" }, status: 200 },
        ),
    );
    vi.stubGlobal("fetch", fetchMock);
    window.location.hash = `#/demo?journey=chatgpt&session=${sessionId}`;
    render(
      <Dashboard
        data={{ ...data, toolCalls: oldTunnelCalls }}
        loading={false}
        onRefresh={vi.fn()}
      />,
    );

    expect(
      await screen.findByRole("heading", {
        name: "Secure tunnel ready",
      }),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("heading", { name: "Secure tunnel ready" }),
    ).toBeInTheDocument();
    expect(
      screen.getByText("ChatGPT tool calls").closest("li"),
    ).toHaveAttribute("aria-current", "step");
    expect(screen.getByText("0/3 complete")).toBeInTheDocument();
    expect(
      screen.getByRole("button", { name: "Copy allowed search prompt" }),
    ).toBeEnabled();
    expect(
      screen.getByRole("button", {
        name: "Copy approval-required email prompt",
      }),
    ).toBeDisabled();
    expect(
      screen.queryByText(/Use ActionProxy to send a demo email/u),
    ).not.toBeInTheDocument();
    expect(
      screen.getByRole("button", { name: "Copy denied deletion prompt" }),
    ).toBeDisabled();
    await user.click(screen.getByText("Setup details"));
    expect(screen.getByText("actionproxy-first-run-0123456789")).toBeVisible();
    expect(screen.getByText("18787")).toBeVisible();
    await user.click(
      screen.getByRole("button", { name: "Copy allowed search prompt" }),
    );
    expect(screen.getByText("Listening for docs.search")).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledWith(
      `/v1/demo/quickstart/status/${sessionId}`,
      expect.any(Object),
    );
  });

  it("keeps official access help visible while the terminal configures the tunnel", async () => {
    const sessionId = "423e4567-e89b-42d3-a456-426614174000";
    vi.stubGlobal(
      "fetch",
      vi.fn(async () =>
        jsonResponse({
          approvalTimeoutMs: 300_000,
          checks: [
            { id: "gateway", state: "pass" },
            { id: "tunnel_client", state: "pass" },
            { id: "tunnel_doctor", state: "running" },
          ],
          journey: "chatgpt",
          schemaVersion: "actionproxy.quickstart.v1",
          sessionId,
          setupDetails: {
            composeVersion: "2.35.1",
            dockerVersion: "28.1.1",
            nodeVersion: "24.11.0",
            port: 18787,
            projectName: "actionproxy-first-run-0123456789",
          },
          setupStage: "tunnel_checking",
          startedAt: "2026-08-02T08:00:00.000Z",
          updatedAt: "2026-08-02T08:00:01.000Z",
        }),
      ),
    );
    window.location.hash = `#/demo?journey=chatgpt&session=${sessionId}`;

    render(<Dashboard data={data} loading={false} onRefresh={vi.fn()} />);

    const support = (
      await screen.findByRole("heading", {
        name: "Finish secure-tunnel setup in Terminal",
      })
    ).closest<HTMLElement>(".chatgpt-setup-support");
    expect(support).not.toBeNull();
    expect(support).toHaveTextContent(
      "guides tunnel access, explicit-consent installation and rechecking",
    );
    expect(support).toHaveTextContent(
      "never asks for the tunnel ID or runtime key",
    );
    expect(support).toHaveTextContent(
      "Installation happens only after you choose I in Terminal or explicitly run the local install command.",
    );
    expect(support).toHaveTextContent(
      "This browser cannot install software or start processes",
    );
    expect(support).toHaveTextContent("./actionproxy doctor --chatgpt");
    expect(support).toHaveTextContent("remains read-only");
    expect(support).toHaveTextContent("./actionproxy tunnel-client remove");
    expect(support).toHaveTextContent("Tunnels Read + Use");
    expect(
      within(support!).getByRole("link", { name: /Platform tunnel settings/i }),
    ).toHaveAttribute(
      "href",
      "https://platform.openai.com/settings/organization/tunnels",
    );
    expect(
      within(support!).getByRole("link", { name: /Developer-mode guidance/i }),
    ).toBeInTheDocument();
    expect(
      within(support!).getByRole("button", { name: "Copy admin request" }),
    ).toBeEnabled();
    expect(
      within(support!).queryByLabelText(/runtime key/i),
    ).not.toBeInTheDocument();
  });

  it.each([
    [
      "gateway_ready",
      "Continue secure-tunnel setup",
      "The previous launcher paused before starting the secure tunnel.",
    ],
    [
      "tunnel_stopped",
      "Reconnect secure tunnel",
      "The secure tunnel is no longer connected.",
    ],
    [
      "failed",
      "Retry secure-tunnel setup",
      "The launcher reported a setup failure and has stopped.",
    ],
  ] as const)(
    "offers an exact terminal recovery when ChatGPT setup is %s",
    async (setupStage, heading, explanation) => {
      const sessionId = "523e4567-e89b-42d3-a456-426614174000";
      vi.stubGlobal(
        "fetch",
        vi.fn(async () =>
          jsonResponse({
            approvalTimeoutMs: 300_000,
            checks: [
              { id: "gateway", state: "pass" },
              {
                id: "tunnel_readiness",
                remediationCode: "tunnel_disconnected",
                state: setupStage === "failed" ? "fail" : "action_required",
              },
            ],
            journey: "chatgpt",
            schemaVersion: "actionproxy.quickstart.v1",
            sessionId,
            setupDetails: {
              composeVersion: "2.35.1",
              dockerVersion: "28.1.1",
              nodeVersion: "24.11.0",
              port: 18787,
              projectName: "actionproxy-first-run-0123456789",
            },
            setupStage,
            startedAt: "2026-08-02T08:00:00.000Z",
            updatedAt: "2026-08-02T08:00:01.000Z",
          }),
        ),
      );
      window.location.hash = `#/demo?journey=chatgpt&session=${sessionId}`;

      render(<Dashboard data={data} loading={false} onRefresh={vi.fn()} />);

      const support = (
        await screen.findByRole("heading", { name: heading })
      ).closest<HTMLElement>(".chatgpt-setup-support");
      expect(support).not.toBeNull();
      expect(support).toHaveTextContent(explanation);
      expect(support).toHaveTextContent("./actionproxy chatgpt");
      expect(support).toHaveTextContent(
        "local gateway and audit evidence remain available",
      );
      expect(support).not.toHaveTextContent("current action");
    },
  );

  it("shows live companion readiness for a deep-linked local proof", async () => {
    const sessionId = "323e4567-e89b-42d3-a456-426614174000";
    const fetchMock = vi.fn(async () =>
      jsonResponse({
        approvalTimeoutMs: 300_000,
        checks: [{ id: "gateway", state: "pass" }],
        journey: "local",
        schemaVersion: "actionproxy.quickstart.v1",
        sessionId,
        setupStage: "gateway_ready",
        startedAt: "2026-08-02T08:00:00.000Z",
        updatedAt: "2026-08-02T08:00:01.000Z",
      }),
    );
    vi.stubGlobal("fetch", fetchMock);
    window.location.hash = `#/demo?journey=local&session=${sessionId}`;

    render(<Dashboard data={data} loading={false} onRefresh={vi.fn()} />);

    expect(
      await screen.findByRole("heading", { name: "Local gateway ready" }),
    ).toBeInTheDocument();
    expect(screen.getByText(`Session ${sessionId}`)).toBeInTheDocument();
    expect(
      screen.getByRole("heading", { name: "Local lifecycle proof" }),
    ).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledWith(
      `/v1/demo/quickstart/status/${sessionId}`,
      expect.any(Object),
    );
    const user = userEvent.setup();
    await user.click(screen.getByRole("link", { name: "Inspect evidence" }));
    await screen.findByRole("heading", { name: "Audit log" });
    await user.click(screen.getByRole("link", { name: "Quickstart" }));
    expect(await screen.findByText(`Session ${sessionId}`)).toBeInTheDocument();
    expect(window.location.hash).toBe(
      `#/demo?journey=local&session=${sessionId}`,
    );
  });

  it("requires human approval evidence and rechecks it after returning from Audit", async () => {
    const user = userEvent.setup();
    const calls = [
      oldTunnelCall("docs.search", "executed", "allow", 0),
      oldTunnelCall("gmail.send_email", "executed", "allow", 1),
      oldTunnelCall("dangerous.delete_customer", "blocked", "deny", 2),
    ];
    const steps = ["search-docs", "send-email", "delete-customer"];
    const ids = calls.map((call, index) => {
      call.metadata = {
        demo: "customer-support-agent",
        visualStep: steps[index],
      };
      return [steps[index], { toolCallId: call.id }];
    });
    window.localStorage.setItem(
      "actionproxy.agentDemoRuns.v1",
      JSON.stringify(Object.fromEntries(ids)),
    );
    window.location.hash = "#/demo?journey=local&guided=1";
    const verify = vi.fn(async () =>
      jsonResponse({ valid: true, checked: 8, errors: [] }),
    );
    vi.stubGlobal("fetch", verify);
    const show = (auditEvents: DashboardData["auditEvents"]) => (
      <Dashboard
        data={{ ...data, toolCalls: calls, auditEvents }}
        loading={false}
        onRefresh={vi.fn()}
      />
    );
    const { rerender } = render(show([]));
    expect(
      screen.getByRole("button", { name: "Verify audit chain" }),
    ).toBeDisabled();
    expect(verify).not.toHaveBeenCalled();
    calls[1]!.decision = "require_approval";
    const evidence = [
      ["policy.allow", "tool_call.executed"],
      [
        "policy.require_approval",
        "approval.created",
        "approval.approved",
        "execution.attempt_dispatched",
        "tool_call.executed",
      ],
      ["policy.deny"],
    ].flatMap((events, index) =>
      events.map((type) => auditEvent(type + index, type, calls[index]!.id)),
    );
    rerender(
      show(evidence.filter((event) => event.type !== "approval.approved")),
    );
    expect(verify).not.toHaveBeenCalled();
    rerender(show(evidence));
    expect(
      await screen.findByText("Quickstart complete: audit chain verified"),
    ).toHaveFocus();
    await user.click(screen.getByRole("link", { name: "Inspect evidence" }));
    await screen.findByRole("heading", { name: "Audit log" });
    await user.click(screen.getByRole("link", { name: "Quickstart" }));
    await screen.findByText("Quickstart complete: audit chain verified");
    expect(verify).toHaveBeenCalledTimes(2);
  });

  it("unlocks verified ChatGPT proof only after exact audit invariants pass", async () => {
    const user = userEvent.setup();
    const writeText = vi.fn().mockResolvedValue(undefined);
    vi.stubGlobal("navigator", { clipboard: { writeText } });
    const sessionId = "223e4567-e89b-42d3-a456-426614174000";
    const sessionStartedAt = new Date(Date.now() - 60_000);
    const proofCalls = [
      oldTunnelCall("docs.search", "executed", "allow", 0),
      oldTunnelCall("gmail.send_email", "rejected", "require_approval", 1),
      oldTunnelCall("dangerous.delete_customer", "blocked", "deny", 2),
    ].map((call, index) => ({
      ...call,
      createdAt: new Date(
        sessionStartedAt.getTime() + (index + 1) * 1_000,
      ).toISOString(),
      id: `proof_call_${index}`,
      metadata: {
        ...call.metadata,
        actionproxyQuickstartSessionId: sessionId,
      },
      updatedAt: new Date(
        sessionStartedAt.getTime() + (index + 1) * 1_000,
      ).toISOString(),
    }));
    let checked = 24;
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url === "/v1/audit/verify")
        return jsonResponse({ checked, errors: [], valid: true });
      return jsonResponse({
        approvalTimeoutMs: 300_000,
        checks: [
          { id: "gateway", state: "pass" },
          { id: "tunnel_readiness", state: "pass" },
        ],
        journey: "chatgpt",
        schemaVersion: "actionproxy.quickstart.v1",
        sessionId,
        setupDetails: {
          composeVersion: "2.35.1",
          dockerVersion: "28.1.1",
          nodeVersion: "24.11.0",
          port: 18787,
          projectName: "actionproxy-first-run-0123456789",
          runtimeKeyExcludedFromDocker: true,
        },
        setupStage: "tunnel_ready",
        startedAt: sessionStartedAt.toISOString(),
        tunnelUiUrl: "http://127.0.0.1:4040",
        updatedAt: new Date().toISOString(),
      });
    });
    vi.stubGlobal("fetch", fetchMock);
    window.location.hash = `#/demo?journey=chatgpt&session=${sessionId}`;
    const proof = (calls: typeof proofCalls) => (
      <Dashboard
        data={{
          ...data,
          auditEvents: [
            auditEvent("audit_search_policy", "policy.allow", calls[0]!.id),
            auditEvent("audit_search", "tool_call.executed", calls[0]!.id),
            auditEvent(
              "audit_email_policy",
              "policy.require_approval",
              calls[1]!.id,
            ),
            auditEvent("audit_email_created", "approval.created", calls[1]!.id),
            auditEvent("audit_email", "approval.rejected", calls[1]!.id),
            auditEvent("audit_delete", "policy.deny", calls[2]!.id),
          ],
          toolCalls: calls,
        }}
        loading={false}
        onRefresh={vi.fn()}
      />
    );
    const { rerender } = render(proof(proofCalls));

    expect(
      await screen.findByRole("heading", {
        name: "You governed three Quickstart MCP tool calls from your Mac",
      }),
    ).toBeInTheDocument();
    expect(
      screen.getByText("Email rejected by you; no execution occurred."),
    ).toBeInTheDocument();
    expect(screen.getByText("./actionproxy stop")).toBeInTheDocument();
    expect(
      screen.getByRole("button", { name: "Copy sanitized proof" }),
    ).toBeEnabled();
    expect(
      screen.getByText(/ActionProxy verified the local MCP path/i),
    ).toHaveTextContent("Confirm the upstream ChatGPT result");
    expect(
      screen.getByText(/ChatGPT may show its own confirmation/u),
    ).toHaveTextContent("separate from the ActionProxy policy decision");
    vi.stubGlobal("navigator", {});
    await user.click(
      screen.getByRole("button", { name: "Copy sanitized proof" }),
    );
    expect(screen.getByRole("alert")).toHaveTextContent(/copy.*manually/i);
    expect(screen.queryByText("Proof copied")).toBeNull();
    vi.stubGlobal("navigator", { clipboard: { writeText } });
    await user.click(
      screen.getByRole("button", { name: "Copy sanitized proof" }),
    );
    expect(screen.queryByRole("alert")).toBeNull();
    expect(screen.getByText("Proof copied")).toBeVisible();
    expect(writeText).toHaveBeenCalledWith(
      expect.stringContaining("ActionProxy Quickstart MCP proof (local)"),
    );
    expect(writeText).toHaveBeenCalledWith(
      expect.stringContaining("Confirm the upstream ChatGPT result"),
    );
    await user.click(screen.getByRole("button", { name: "Start a new proof" }));
    expect(
      screen.queryByRole("heading", {
        name: "You governed three Quickstart MCP tool calls from your Mac",
      }),
    ).not.toBeInTheDocument();
    expect(screen.getByText("0/3 complete")).toBeInTheDocument();

    checked = 30;
    rerender(
      proof(
        proofCalls.map((call, index) => ({
          ...call,
          id: `next_call_${index}`,
          createdAt: new Date(Date.now() + (index + 1) * 1000).toISOString(),
        })),
      ),
    );
    await screen.findByText("Start a new proof");
    expect(screen.queryByText("Proof copied")).toBeNull();
    await user.click(
      screen.getByRole("button", { name: "Copy sanitized proof" }),
    );
    expect(writeText).toHaveBeenLastCalledWith(
      expect.stringContaining("30 events checked"),
    );
  });

  it("keeps a paused effect prominent and returns its reviewer to Quickstart", () => {
    const originalTitle = document.title;
    const sessionId = "123e4567-e89b-42d3-a456-426614174000";
    const pendingData: DashboardData = {
      ...data,
      pendingApprovals: [
        {
          createdAt: "2026-08-02T08:00:01.000Z",
          id: "approval_email",
          originalInput: { to: "customer@example.com" },
          requestedBy: "local-demo@example.com",
          status: "pending",
          toolCallId: "call_email",
          updatedAt: "2026-08-02T08:00:01.000Z",
        },
      ],
      toolCalls: [
        {
          agentId: "customer-support-agent",
          createdAt: "2026-08-02T08:00:01.000Z",
          decision: "require_approval",
          id: "call_email",
          input: { to: "customer@example.com" },
          metadata: {
            demo: "customer-support-agent",
            demoQuickstartGuided: true,
            demoQuickstartSessionId: sessionId,
          },
          reason: "Propose a mock customer email",
          requestedBy: "local-demo@example.com",
          status: "pending_approval",
          toolName: "gmail.send_email",
          updatedAt: "2026-08-02T08:00:01.000Z",
        },
      ],
    };
    window.location.hash = "#/audit";
    const { unmount } = render(
      <Dashboard data={pendingData} loading={false} onRefresh={vi.fn()} />,
    );

    const message = screen.getByText("Action paused. Nothing has executed.");
    const banner = message.closest(".quickstart-pending-banner");
    expect(banner).not.toBeNull();
    expect(
      within(banner as HTMLElement).getByRole("link", {
        name: "Review approval",
      }),
    ).toHaveAttribute(
      "href",
      "#/approvals/approval_email?returnTo=%23%2Fdemo%3Fjourney%3Dlocal%26session%3D123e4567-e89b-42d3-a456-426614174000%26guided%3D1",
    );
    expect(document.title).toBe("Approval waiting · ActionProxy");

    unmount();
    expect(document.title).toBe(originalTitle);
  });

  it("keeps other sessions and external grants out of the mock Quickstart", async () => {
    const sessionId = "current-session-id";
    const pending = (id: string, mode: "external_grant" | "local_mock") => {
      const { toolCall, approval } = emailApprovalRecord();
      toolCall.id = approval.toolCallId = id;
      approval.id = id + "_approval";
      toolCall.actionEnvelope = { executionMode: mode };
      toolCall.metadata.demoQuickstartSessionId = sessionId;
      return { toolCall, approval };
    };
    const external = pending("external", "external_grant");
    const other = pending("other", "local_mock");
    other.toolCall.metadata.demoQuickstartSessionId = "other-session-id";
    const current = pending("current", "local_mock");
    const review = emailApprovalReview(external, "fresh");
    review.actionEnvelope.executionMode = "external_grant";
    vi.stubGlobal("fetch", async (url: string) =>
      jsonResponse(
        url.endsWith("/review")
          ? review
          : {
              sessionId,
              journey: "local",
              setupStage: "gateway_ready",
              checks: [],
            },
      ),
    );
    window.location.hash = "#/demo?journey=local&session=" + sessionId;
    const show = (...rows: Array<typeof current>) => (
      <Dashboard
        data={{
          ...data,
          pendingApprovals: rows.map((row) => row.approval),
          toolCalls: rows.map((row) => row.toolCall),
        }}
        loading={false}
        onRefresh={vi.fn()}
      />
    );
    const { rerender } = render(show(external, other));
    expect(screen.queryByRole("link", { name: "Review approval" })).toBeNull();
    rerender(show(external, other, current));
    expect(
      screen.getByRole("link", { name: "Review approval" }),
    ).toHaveAttribute(
      "href",
      expect.stringContaining("#/approvals/current_approval?"),
    );
    const user = userEvent.setup();
    await user.click(screen.getByRole("link", { name: /^Approvals/ }));
    await user.click(await screen.findByText("external", { selector: "code" }));
    expect(await screen.findByText("External execution grant.")).toBeVisible();
    const reject = screen.getByRole("button", { name: "Reject" });
    await user.click(reject);
    await user.click(screen.getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(reject).toHaveFocus());
  });

  it("does not report an empty queue when access is restricted", () => {
    window.location.hash = "#/approvals";
    render(
      <Dashboard
        data={{ ...data, restrictedSections: ["approvals"] }}
        loading={false}
        onRefresh={vi.fn()}
      />,
    );
    expect(screen.getByRole("main")).not.toHaveTextContent(
      /0 pending|No approvals waiting/,
    );
  });

  it("returns a trusted tunnel approval to its metadata-bound session from another route", () => {
    const sessionId = "423e4567-e89b-42d3-a456-426614174000";
    const approval: ApprovalRecord = {
      createdAt: "2026-08-02T08:00:01.000Z",
      id: "tunnel_approval",
      originalInput: { to: "customer@example.com" },
      requestedBy: "chatgpt-tunnel-demo",
      status: "pending",
      toolCallId: "tunnel_email",
      updatedAt: "2026-08-02T08:00:01.000Z",
    };
    const toolCall: ToolCallRecord = {
      agentId: "actionproxy-chatgpt-tunnel-demo",
      createdAt: "2026-08-02T08:00:01.000Z",
      decision: "require_approval",
      id: "tunnel_email",
      input: { to: "customer@example.com" },
      metadata: {
        actionproxyQuickstartOrigin: "secure_mcp_tunnel",
        actionproxyQuickstartSessionId: sessionId,
      },
      reason: "Propose a mock customer email",
      requestedBy: "chatgpt-tunnel-demo",
      status: "pending_approval",
      toolName: "gmail.send_email",
      updatedAt: "2026-08-02T08:00:01.000Z",
    };
    window.location.hash = "#/audit";
    const { rerender } = render(
      <Dashboard
        data={{
          ...data,
          pendingApprovals: [approval],
          toolCalls: [toolCall],
        }}
        loading={false}
        onRefresh={vi.fn()}
      />,
    );

    expect(
      screen.getByRole("link", { name: "Review approval" }),
    ).toHaveAttribute(
      "href",
      `#/approvals/tunnel_approval?returnTo=%23%2Fdemo%3Fjourney%3Dchatgpt%26session%3D${sessionId}`,
    );

    rerender(
      <Dashboard
        data={{
          ...data,
          pendingApprovals: [approval],
          toolCalls: [
            {
              ...toolCall,
              metadata: {
                ...toolCall.metadata,
                actionproxyQuickstartSessionId: "invalid",
              },
            },
          ],
        }}
        loading={false}
        onRefresh={vi.fn()}
      />,
    );
    expect(
      screen.getByRole("link", { name: "Review approval" }),
    ).toHaveAttribute("href", "#/approvals/tunnel_approval");
  });

  it("renders a human-first email review and blocks stale decisions", async () => {
    const user = userEvent.setup();
    let record = emailApprovalRecord();
    let reviewLoads = 0;
    const fetchMock = vi.fn(
      async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        if (url.endsWith("/review")) {
          reviewLoads += 1;
          return jsonResponse(
            emailApprovalReview(record, reviewLoads === 1 ? "stale" : "fresh"),
          );
        }
        if (init?.method === "POST" && url.endsWith("/reject")) {
          record = {
            approval: { ...record.approval, status: "rejected" },
            toolCall: { ...record.toolCall, status: "rejected" },
          };
          return jsonResponse(record);
        }
        if (url === "/v1/approvals/approval_email") {
          return jsonResponse(record);
        }
        throw new Error(`Unexpected request: ${url}`);
      },
    );
    vi.stubGlobal("fetch", fetchMock);
    window.location.hash =
      "#/approvals/approval_email?returnTo=%23%2Fdemo%3Fjourney%3Dlocal";
    render(
      <Dashboard
        data={emailApprovalDashboardData()}
        loading={false}
        onRefresh={vi.fn()}
      />,
    );

    expect(
      await screen.findByRole("heading", {
        name: "Review the proposed email",
      }),
    ).toBeInTheDocument();
    expect(screen.getByText("customer@example.com")).toBeInTheDocument();
    expect(screen.getByText("Refund update")).toBeInTheDocument();
    expect(screen.getByText("Your request is ready.")).toBeInTheDocument();
    expect(
      within(screen.getByLabelText("Proposal source chain")).getByText(
        "ActionProxy",
      ),
    ).toBeInTheDocument();
    expect(
      screen.getByText("Nothing has executed yet.", { exact: true }),
    ).toBeInTheDocument();
    expect(
      screen
        .getByText("Technical details and integrity evidence")
        .closest("details"),
    ).not.toHaveAttribute("open");
    expect(
      screen.getByRole("button", { name: "Approve exact proposal" }),
    ).toBeDisabled();

    await user.click(screen.getByRole("button", { name: "Refresh review" }));
    await waitFor(() =>
      expect(
        screen.getByRole("button", { name: "Approve exact proposal" }),
      ).toBeEnabled(),
    );
    await user.click(screen.getByRole("button", { name: "Reject" }));
    expect(
      fetchMock.mock.calls.filter((call) => call[1]?.method === "POST"),
    ).toHaveLength(0);
    const reason = screen.getByLabelText("Rejection reason");
    expect(reason).toHaveFocus();
    expect(
      screen.getByRole("button", { name: "Approve exact proposal" }),
    ).toBeDisabled();
    await user.type(reason, "The message needs another review.");
    await user.click(screen.getByRole("button", { name: "Confirm rejection" }));

    expect(
      await screen.findByText("Rejected. Nothing was sent."),
    ).toBeInTheDocument();
    expect(screen.queryByText("Email waiting for review")).toBeNull();
    expect(screen.getByRole("link", { name: "Return now" })).toHaveAttribute(
      "href",
      "#/demo?journey=local",
    );
  });

  it.each([
    ["gmail.send_email", "Email waiting for review"],
    ["local.write_note", "File waiting for review"],
    ["tickets.route", "Tool input"],
  ])(
    "shows all %s arguments before the decision, preserving redaction",
    async (tool, heading) => {
      const record = emailApprovalRecord();
      record.toolCall.toolName = tool;
      record.approval.originalInput = {
        to: ["support@example.test", "review@example.test"],
        bcc: "audit@example.test",
        delivery: { priority: 0, token: "hidden-canary" },
      };
      record.toolCall.input = record.approval.originalInput;
      vi.stubGlobal("fetch", async () =>
        jsonResponse(emailApprovalReview(record, "fresh")),
      );
      window.location.hash = "#/approvals/approval_email";
      render(<Dashboard data={data} loading={false} onRefresh={vi.fn()} />);

      const preview = await screen.findByRole("region", { name: heading });
      expect(preview).toBeVisible();
      expect(preview).toHaveTextContent("review@example.test");
      if (tool === "gmail.send_email") {
        expect(
          within(preview).getByText("Bcc").parentElement,
        ).toHaveTextContent("audit@example.test");
      } else {
        expect(preview).toHaveTextContent('"bcc": "audit@example.test"');
      }
      expect(preview).toHaveTextContent('"priority": 0');
      expect(preview).toHaveTextContent("[REDACTED]");
      expect(document.body).not.toHaveTextContent("hidden-canary");
      expect(screen.getByText(/Some values are hidden/)).toBeVisible();
      expect(
        screen.getByText(record.toolCall.id, { selector: "code" }),
      ).toBeVisible();
    },
  );

  it("lists email copies as recipients and retains unusual values as JSON", async () => {
    const record = emailApprovalRecord();
    vi.stubGlobal("fetch", async () =>
      jsonResponse(emailApprovalReview(record, "fresh")),
    );
    window.location.hash = "#/approvals/approval_email";
    render(<Dashboard data={data} loading={false} onRefresh={vi.fn()} />);
    const user = userEvent.setup();
    await user.click(await screen.findByText("Edit input JSON"));
    const editor = screen.getByLabelText("Approved input JSON");
    const change = (cc: unknown) =>
      fireEvent.change(editor, {
        target: {
          value: JSON.stringify({
            cc,
            bcc: ["a@example.test", "b@example.test"],
          }),
        },
      });
    change("copy@example.test");
    expect(screen.getByText("Cc").parentElement).toHaveTextContent(
      "copy@example.test",
    );
    expect(screen.getByText("Bcc").parentElement).toHaveTextContent(
      "b@example.test",
    );
    expect(screen.queryByText("Additional input")).toBeNull();
    change(["copy@example.test", { address: "other@example.test" }]);
    const preview = screen.getByRole("region", {
      name: "Email waiting for review",
    });
    expect(within(preview).getByText("Additional input")).toBeVisible();
    expect(preview).toHaveTextContent('"address": "other@example.test"');
  });

  it("never previews or offers to approve the original while an edit is invalid", async () => {
    const record = emailApprovalRecord();
    vi.stubGlobal("fetch", async () =>
      jsonResponse(emailApprovalReview(record, "fresh")),
    );
    window.location.hash = "#/approvals/approval_email";
    render(<Dashboard data={data} loading={false} onRefresh={vi.fn()} />);
    const user = userEvent.setup();
    await user.click(
      await screen.findByText("Technical details and integrity evidence"),
    );
    const editor = screen.getByLabelText("Approved input JSON");
    fireEvent.change(editor, { target: { value: '{"to":' } });
    expect(editor).toHaveAttribute("aria-invalid", "true");
    expect(screen.getByRole("alert")).toHaveTextContent(
      "Input JSON is invalid.",
    );
    expect(screen.queryByText("customer@example.com")).toBeNull();
    expect(screen.getByRole("button", { name: /Approve/ })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Reject" })).toBeEnabled();
    for (const value of [
      '{"amount":[1e999]}',
      '{"id":9007199254740993}',
      '{"amount":1e-999}',
    ]) {
      fireEvent.change(editor, { target: { value } });
      expect(screen.getByRole("alert")).toHaveTextContent("out of range");
      expect(screen.getByRole("button", { name: /Approve/ })).toBeDisabled();
    }
    fireEvent.change(editor, {
      target: { value: '{"message": "a:b", "to":"a","\\u0074o":"b"}' },
    });
    expect(screen.getByRole("alert")).toHaveTextContent("duplicate");
    expect(screen.getByRole("button", { name: /Approve/ })).toBeDisabled();
    await user.click(
      screen.getByRole("button", { name: "Restore original input" }),
    );
    expect(screen.queryByRole("alert")).toBeNull();
    expect(screen.getByText("customer@example.com")).toBeVisible();
    expect(
      screen.getByRole("button", { name: "Approve exact proposal" }),
    ).toBeEnabled();
  });

  it("isolates drafts and review hashes when the banner opens a second pending approval", async () => {
    const first = emailApprovalRecord();
    const second = emailApprovalRecord();
    second.approval.id = "second";
    second.toolCall.id = second.approval.toolCallId = "second_call";
    second.approval.originalInput.to = "second@example.com";
    second.toolCall.input.to = "second@example.com";
    const user = userEvent.setup();
    const fetchMock = vi.fn(
      async (input: RequestInfo | URL, init?: RequestInit) => {
        const record = String(input).includes("/second/") ? second : first;
        if (init?.method === "POST") return jsonResponse(record);
        return jsonResponse({
          ...emailApprovalReview(record, "fresh"),
          reviewHash: record.approval.id + "_hash",
        });
      },
    );
    vi.stubGlobal("fetch", fetchMock);
    window.location.hash = "#/approvals/approval_email";
    render(
      <Dashboard
        data={{
          ...data,
          pendingApprovals: [second.approval, first.approval],
          toolCalls: [second.toolCall, first.toolCall],
        }}
        loading={false}
        onRefresh={vi.fn()}
      />,
    );
    await screen.findByText("approval_email_hash");
    fireEvent.change(screen.getByLabelText("Approved input JSON"), {
      target: { value: '{"to":"draft@example.com"}' },
    });
    await user.click(screen.getByRole("link", { name: "Review approval" }));
    await screen.findByText("second_hash");
    expect(screen.getByText("second@example.com")).toBeInTheDocument();
    await user.click(
      screen.getByRole("button", { name: "Approve exact proposal" }),
    );
    const request = fetchMock.mock.calls.find(
      ([, init]) => init?.method === "POST",
    );
    expect(request?.[0]).toBe("/v1/approvals/second/approve");
    expect(JSON.parse(String(request?.[1]?.body))).toMatchObject({
      inputDecision: { mode: "original" },
      reviewHash: "second_hash",
    });
  });

  it.each(["page_two", "[REDACTED]"])(
    "never submits masked input as an edit (%s)",
    async (value) => {
      const record = emailApprovalRecord();
      record.approval.originalInput.paginationToken = value;
      const fetchMock = vi.fn(
        async (_input: RequestInfo | URL, init?: RequestInit) =>
          jsonResponse(
            init?.method === "POST"
              ? record
              : emailApprovalReview(record, "fresh"),
          ),
      );
      vi.stubGlobal("fetch", fetchMock);
      window.location.hash = "#/approvals/approval_email";
      render(<Dashboard data={data} loading={false} onRefresh={vi.fn()} />);
      await screen.findByText("hash_review");
      expect(screen.getByLabelText("Approved input JSON")).toBeDisabled();
      await userEvent
        .setup()
        .click(screen.getByRole("button", { name: "Approve exact proposal" }));
      const request = fetchMock.mock.calls.find(
        ([, init]) => init?.method === "POST",
      );
      expect(JSON.parse(String(request?.[1]?.body)).inputDecision).toEqual({
        mode: "original",
      });
    },
  );

  it.each(["failed", "executed"] as const)(
    "reconciles an approved deep link with a %s runner result",
    async (status) => {
      const record = emailApprovalRecord();
      record.approval.status = "approved";
      record.toolCall.status = "authorized";
      record.toolCall.metadata = {};
      vi.stubGlobal(
        "fetch",
        vi.fn(async () => jsonResponse(emailApprovalReview(record, "fresh"))),
      );
      window.location.hash = "#/approvals/approval_email";
      const { rerender } = render(
        <Dashboard data={data} loading={false} onRefresh={vi.fn()} />,
      );
      await screen.findByText(/waiting for the external runner/);
      rerender(
        <Dashboard
          data={{ ...data, toolCalls: [{ ...record.toolCall, status }] }}
          loading={false}
          onRefresh={vi.fn()}
        />,
      );
      expect(
        screen.queryByText(/waiting for the external runner/),
      ).not.toBeInTheDocument();
      expect(
        screen.getByText(
          status === "failed" ? /Execution failed/ : /Execution completed/,
        ),
      ).toBeInTheDocument();
    },
  );

  it("serializes an inline-edited approval and renders the edited proposal", async () => {
    const user = userEvent.setup();
    let record = emailApprovalRecord();
    const editedInput = {
      body: "Your refund has been approved.",
      subject: "Refund approved",
      to: "customer@example.com",
    };
    const fetchMock = vi.fn(
      async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        if (url.endsWith("/review")) {
          return jsonResponse(emailApprovalReview(record, "fresh"));
        }
        if (init?.method === "POST" && url.endsWith("/approve")) {
          expect(JSON.parse(String(init.body))).toEqual({
            approvedBy: "local-reviewer@example.com",
            inputDecision: { input: editedInput, mode: "edited" },
            reviewHash: "hash_review",
          });
          record = {
            approval: {
              ...record.approval,
              editedInput,
              status: "approved",
            },
            toolCall: {
              ...record.toolCall,
              input: editedInput,
              status: "executed",
            },
          };
          return jsonResponse(record);
        }
        if (url === "/v1/approvals/approval_email") {
          return jsonResponse(record);
        }
        throw new Error(`Unexpected request: ${url}`);
      },
    );
    vi.stubGlobal("fetch", fetchMock);
    window.location.hash = "#/approvals/approval_email";
    render(
      <Dashboard
        data={emailApprovalDashboardData()}
        loading={false}
        onRefresh={vi.fn()}
      />,
    );

    expect(
      await screen.findByRole("button", { name: "Approve exact proposal" }),
    ).toBeEnabled();
    await user.click(
      screen.getByText("Technical details and integrity evidence"),
    );
    fireEvent.change(screen.getByLabelText("Approved input JSON"), {
      target: { value: JSON.stringify(editedInput, null, 2) },
    });

    expect(
      screen.getByText("Your refund has been approved."),
    ).toBeInTheDocument();
    expect(screen.getByText("Edited in technical details")).toBeInTheDocument();
    await user.click(
      screen.getByRole("button", { name: "Approve edited proposal" }),
    );

    expect(
      await screen.findByText("Executed successfully exactly once."),
    ).toBeInTheDocument();
    expect(
      fetchMock.mock.calls.filter(
        ([input, init]) =>
          String(input).endsWith("/approve") && init?.method === "POST",
      ),
    ).toHaveLength(1);
  });

  it("describes only the locally verified MCP provenance while an approved tunnel call finishes", async () => {
    const sessionId = "523e4567-e89b-42d3-a456-426614174000";
    const base = emailApprovalRecord();
    const record = {
      approval: { ...base.approval, status: "approved" as const },
      toolCall: {
        ...base.toolCall,
        agentId: "actionproxy-chatgpt-tunnel-demo",
        metadata: {
          actionproxyQuickstartOrigin: "secure_mcp_tunnel",
          actionproxyQuickstartSessionId: sessionId,
        },
        requestedBy: "chatgpt-tunnel-demo",
        status: "authorized" as const,
      },
    };
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input);
        if (url.endsWith("/review"))
          return jsonResponse(emailApprovalReview(record, "fresh"));
        if (url === "/v1/approvals/approval_email") return jsonResponse(record);
        throw new Error(`Unexpected request: ${url}`);
      }),
    );
    window.location.hash = "#/approvals/approval_email";

    render(
      <Dashboard
        data={{ ...data, toolCalls: [record.toolCall] }}
        loading={false}
        onRefresh={vi.fn()}
      />,
    );

    expect(
      await screen.findByText(
        "Approved; the MCP client is finishing the mock call",
      ),
    ).toBeInTheDocument();
    const chain = screen.getByLabelText("Proposal source chain");
    expect(
      within(chain).getByText("Quickstart MCP request"),
    ).toBeInTheDocument();
    expect(within(chain).getByText("ActionProxy")).toBeInTheDocument();
    expect(within(chain).queryByText("ChatGPT")).not.toBeInTheDocument();
    expect(
      within(chain).queryByText("Secure MCP Tunnel"),
    ).not.toBeInTheDocument();
  });

  it.each([
    ["a javascript URL", "javascript:alert(1)"],
    ["an external URL", "https://evil.example/#/demo?journey=local"],
    ["an invalid session", "#/demo?journey=local&session=bad"],
    [
      "an encoded query injection",
      "#/demo?journey=local%26next%3Djavascript%3Aalert(1)",
    ],
    ["malformed encoding", "#/demo?journey=%E0%A4%A"],
    ["duplicate journey values", "#/demo?journey=local&journey=chatgpt"],
  ])(
    "ignores %s supplied as an approval return target",
    async (_label, returnTo) => {
      const base = emailApprovalRecord();
      const record = {
        approval: { ...base.approval, status: "rejected" as const },
        toolCall: { ...base.toolCall, status: "rejected" as const },
      };
      vi.stubGlobal(
        "fetch",
        vi.fn(async (input: RequestInfo | URL) => {
          const url = String(input);
          if (url.endsWith("/review"))
            return jsonResponse(emailApprovalReview(record, "fresh"));
          if (url === "/v1/approvals/approval_email")
            return jsonResponse(record);
          throw new Error(`Unexpected request: ${url}`);
        }),
      );
      window.location.hash = `#/approvals/approval_email?returnTo=${encodeURIComponent(returnTo)}`;

      render(
        <Dashboard
          data={{ ...data, pendingApprovals: [], toolCalls: [record.toolCall] }}
          loading={false}
          onRefresh={vi.fn()}
        />,
      );

      expect(
        await screen.findByRole("link", { name: "Return now" }),
      ).toHaveAttribute("href", "#/demo?journey=local");
    },
  );

  it.each([
    [
      "local",
      "#/demo?guided=1&session=623e4567-e89b-42d3-a456-426614174000&journey=local",
      "#/demo?journey=local&session=623e4567-e89b-42d3-a456-426614174000&guided=1",
    ],
    [
      "chatgpt",
      "#/demo?session=723e4567-e89b-42d3-a456-426614174000&journey=chatgpt",
      "#/demo?journey=chatgpt&session=723e4567-e89b-42d3-a456-426614174000",
    ],
  ])(
    "canonically reconstructs an encoded %s approval return target",
    async (_journey, returnTo, expectedHref) => {
      const base = emailApprovalRecord();
      const record = {
        approval: { ...base.approval, status: "rejected" as const },
        toolCall: { ...base.toolCall, status: "rejected" as const },
      };
      vi.stubGlobal(
        "fetch",
        vi.fn(async (input: RequestInfo | URL) => {
          const url = String(input);
          if (url.endsWith("/review"))
            return jsonResponse(emailApprovalReview(record, "fresh"));
          if (url === "/v1/approvals/approval_email")
            return jsonResponse(record);
          throw new Error(`Unexpected request: ${url}`);
        }),
      );
      window.location.hash = `#/approvals/approval_email?returnTo=${encodeURIComponent(returnTo)}`;

      render(
        <Dashboard
          data={{ ...data, pendingApprovals: [], toolCalls: [record.toolCall] }}
          loading={false}
          onRefresh={vi.fn()}
        />,
      );

      expect(
        await screen.findByRole("link", { name: "Return now" }),
      ).toHaveAttribute("href", expectedHref);
    },
  );

  it("shows a retry action when dashboard refresh fails", async () => {
    const user = userEvent.setup();
    const refresh = vi.fn();
    render(
      <Dashboard
        data={data}
        error="Gateway unavailable"
        loading={false}
        onRefresh={refresh}
      />,
    );

    expect(screen.getByRole("alert")).toHaveTextContent("Gateway unavailable");
    await user.click(screen.getByRole("button", { name: "Retry" }));
    expect(refresh).toHaveBeenCalledTimes(1);
  });

  it("labels retained data as stale and confirms restart recovery", () => {
    const { rerender } = render(
      <Dashboard
        data={data}
        error="Gateway restarting"
        lastSuccessfulRefreshAt="2026-07-19T12:00:00.000Z"
        loading={false}
        onRefresh={vi.fn()}
        snapshotState="stale"
      />,
    );

    expect(screen.getByRole("alert")).toHaveTextContent(
      "Showing the last successful gateway snapshot",
    );
    expect(screen.getByRole("alert")).toHaveTextContent("Gateway restarting");

    rerender(
      <Dashboard
        data={data}
        loading={false}
        onRefresh={vi.fn()}
        snapshotState="recovered"
      />,
    );

    expect(screen.getByRole("status")).toHaveTextContent(
      "Gateway connection restored",
    );
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("blocks empty, summary-only, revisionless and stale policy edits", async () => {
    const user = userEvent.setup();
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);
    window.location.hash = "#/policy";
    const view = (input: DashboardData) => (
      <Dashboard data={input} loading={!input.policy} onRefresh={vi.fn()} />
    );
    const { rerender } = render(
      view({ ...data, policyFile: null, policy: null }),
    );
    const add = () => screen.getByRole("button", { name: "Add rule" });
    expect(add()).toBeDisabled();
    rerender(view({ ...data, policyFile: null }));
    expect(add()).toBeDisabled();
    rerender(view({ ...data, policyRevision: null }));
    expect(add()).toBeDisabled();
    rerender(view({ ...data, policyRevision: '"first"' }));
    await user.click(add());
    await user.type(screen.getByLabelText("Tool pattern"), "jira.close_issue");
    const save = screen.getByRole("button", { name: "Save rule" });
    expect(save).toBeEnabled();
    rerender(view({ ...data, policyRevision: '"second"' }));
    expect(save).toBeDisabled();
    expect(screen.getByRole("alert")).toHaveTextContent("The policy changed");
    await user.click(save);
    expect(fetchMock).not.toHaveBeenCalled();
    await user.click(screen.getByRole("button", { name: "Cancel" }));
    expect(add()).toBeEnabled();
  });

  it("preserves content-source and influence policy fields during an unrelated edit", async () => {
    const user = userEvent.setup();
    const fetchMock = vi.fn().mockResolvedValue({
      json: () =>
        Promise.resolve({ policy: data.policyFile, summary: data.policy }),
      ok: true,
    });
    vi.stubGlobal("fetch", fetchMock);
    window.location.hash = "#/policy";
    render(
      <Dashboard
        data={{ ...data, policyRevision: '"current"' }}
        loading={false}
        onRefresh={vi.fn()}
      />,
    );

    await user.click(screen.getByRole("button", { name: "Add rule" }));
    const editor = screen
      .getByRole("heading", { name: "Add policy rule" })
      .closest("form");
    expect(editor).not.toBeNull();
    await user.type(
      within(editor!).getByLabelText("Tool pattern"),
      "jira.create_issue",
    );
    await user.click(
      within(editor!).getByRole("button", { name: "Save rule" }),
    );

    const savedPolicy = JSON.parse(
      fetchMock.mock.calls[0]?.[1]?.body as string,
    );
    expect(fetchMock.mock.calls[0]?.[1]?.headers).toMatchObject({
      "if-match": '"current"',
    });
    expect(savedPolicy.default.resultSource).toEqual({ integrity: "unknown" });
    expect(savedPolicy.tools["company.docs.search"].resultSource).toEqual({
      integrity: "organization_managed",
      sourceId: "company-docs",
    });
    expect(savedPolicy.tools["research.notes.append"].influence).toEqual({
      allowFrom: ["none", "organization_managed", "verified_publisher"],
      otherwise: "required",
    });
  });
});

const data: DashboardData = {
  auditEvents: [],
  approvers: null,
  authorizedActions: [],
  health: { ok: true, service: "actionproxy-server" },
  integrations: null,
  pendingApprovals: [],
  policy: {
    defaultRule: {
      approval: "required",
      decision: "require_approval",
      matchType: "default",
      pattern: "default",
      reason: "Unknown tools require approval.",
      resultSource: { integrity: "unknown" },
      risk: "unknown",
    },
    rules: [],
    version: 1,
  },
  policyDetector: { tools: [], unresolvedCount: 0 },
  policyFile: {
    default: {
      approval: "required",
      reason: "Unknown tools require approval.",
      resultSource: { integrity: "unknown" },
      risk: "unknown",
    },
    tools: {
      "company.docs.search": {
        approval: "never",
        reason: "Reviewed internal search.",
        resultSource: {
          integrity: "organization_managed",
          sourceId: "company-docs",
        },
        risk: "closed_world_read",
      },
      "research.notes.append": {
        approval: "never",
        influence: {
          allowFrom: ["none", "organization_managed", "verified_publisher"],
          otherwise: "required",
        },
        reason: "Append an internal research note.",
        resultSource: "none",
        risk: "low_risk_write",
      },
    },
    version: 1,
  },
  toolCalls: [],
};

const oldTunnelCalls: DashboardData["toolCalls"] = [
  oldTunnelCall("docs.search", "executed", "allow", 0),
  oldTunnelCall("gmail.send_email", "executed", "allow", 1),
  oldTunnelCall("dangerous.delete_customer", "blocked", "deny", 2),
];

function oldTunnelCall(
  toolName: string,
  status: "executed" | "blocked" | "rejected",
  decision: "allow" | "deny" | "require_approval",
  index: number,
): DashboardData["toolCalls"][number] {
  return {
    agentId: "actionproxy-chatgpt-tunnel-demo",
    createdAt: `2026-08-01T08:00:0${index}.000Z`,
    decision,
    id: `old_tunnel_call_${index}`,
    input: {},
    metadata: {
      actionproxyQuickstartOrigin: "secure_mcp_tunnel",
      actionproxyQuickstartSessionId: "old-quickstart-session",
      mcpServer: "chatgpt-tunnel-demo",
    },
    reason: "Old tunnel fixture",
    requestedBy: "chatgpt-tunnel-demo",
    status,
    toolName,
    updatedAt: `2026-08-01T08:00:0${index}.000Z`,
  };
}

function auditEvent(id: string, type: string, toolCallId: string) {
  return {
    data: {},
    id,
    timestamp: "2026-08-03T08:00:04.000Z",
    toolCallId,
    type,
  };
}

function emailApprovalDashboardData(): DashboardData {
  const record = emailApprovalRecord();
  return {
    ...data,
    pendingApprovals: [record.approval],
    toolCalls: [record.toolCall],
  };
}

function emailApprovalRecord(): {
  approval: ApprovalRecord;
  toolCall: ToolCallRecord;
} {
  return {
    approval: {
      createdAt: "2026-08-02T08:00:01.000Z",
      id: "approval_email",
      originalInput: {
        body: "Your request is ready.",
        subject: "Refund update",
        to: "customer@example.com",
      },
      originalInputHash: "hash_input",
      requestedBy: "demo-agent@example.com",
      status: "pending",
      toolCallId: "call_email",
      updatedAt: "2026-08-02T08:00:01.000Z",
    },
    toolCall: {
      agentId: "customer-support-demo-agent",
      createdAt: "2026-08-02T08:00:01.000Z",
      decision: "require_approval",
      id: "call_email",
      input: {
        body: "Your request is ready.",
        subject: "Refund update",
        to: "customer@example.com",
      },
      inputHash: "hash_input",
      metadata: { demo: "customer-support-agent" },
      policyReason: "External email requires a human decision.",
      reason: "Draft the requested refund update",
      requestedBy: "demo-agent@example.com",
      risk: "external_communication",
      status: "pending_approval",
      toolName: "gmail.send_email",
      updatedAt: "2026-08-02T08:00:01.000Z",
    },
  };
}

function emailApprovalReview(
  record: ReturnType<typeof emailApprovalRecord>,
  state: "fresh" | "stale",
) {
  return {
    ...record,
    actionEnvelope: {
      actor: { id: "demo-agent@example.com", type: "user" },
      agent: {
        id: "customer-support-demo-agent",
        name: "Customer-support demo agent",
      },
      context: { reason: record.toolCall.reason },
      envelopeHash: "hash_envelope",
      executionMode: "local_mock",
      input: record.approval.originalInput,
      inputHash: "hash_input",
      operation: { kind: "external_send", name: "gmail.send_email" },
      protocol: "actionproxy_http",
      source: { name: "Customer-support demo agent", type: "agent" },
      toolName: "gmail.send_email",
      version: "actionproxy.action.v1",
    },
    freshness: {
      expiresAt: "2026-08-02T08:05:00.000Z",
      renderedAt: "2026-08-02T08:01:00.000Z",
      state,
      warnings:
        state === "stale"
          ? [
              {
                code: "policy_changed",
                message: "Policy changed after this review was rendered.",
                severity: "stale",
              },
            ]
          : [],
    },
    policy: {
      decision: "require_approval",
      reason: "External email requires a human decision.",
      risk: "external_communication",
    },
    proposerRationaleTrust: "untrusted",
    reviewHash: "hash_review",
  };
}

function jsonResponse(value: unknown): Response {
  return new Response(JSON.stringify(value), {
    headers: { "content-type": "application/json" },
    status: 200,
  });
}
