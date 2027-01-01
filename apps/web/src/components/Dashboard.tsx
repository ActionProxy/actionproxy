import {
  Activity,
  Beaker,
  Bell,
  Bot,
  Check,
  ChevronRight,
  Circle,
  ClipboardCheck,
  Copy,
  Database,
  ExternalLink,
  FileSearch,
  Gauge,
  History,
  Plug,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  TriangleAlert,
} from "lucide-react";
import {
  Fragment,
  type CSSProperties,
  type ReactNode,
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import openAiLinks from "../../../../examples/chatgpt-tunnel/openai-links.json";
import type {
  ApprovalRecord,
  ApprovalReview,
  AuditVerification,
  AuditEvent,
  DashboardData,
  JsonObject,
  McpWrapperProfileSummary,
  PolicyDecision,
  QuickstartJourney,
  QuickstartStatus,
  ToolCallRecord,
} from "../types";
import {
  approveApproval,
  downloadAudit,
  fetchApproval,
  fetchApprovalReview,
  fetchAuditVerification,
  fetchQuickstartStatus,
  fetchToolCall,
  rejectApproval,
} from "../lib/actionproxy-client";
import { parseJsonObject } from "../strict-json";
import { AgentDemoPanel, hasLocalProof } from "./AgentDemoPanel";
import { PolicyEditor } from "./PolicyEditor";
import { ToolIntegrationsCard } from "./ToolIntegrationsCard";

interface DashboardProps {
  data: DashboardData;
  error?: string | null;
  lastSuccessfulRefreshAt?: string | null;
  loading: boolean;
  onRefresh: () => Promise<void> | void;
  snapshotState?: DashboardSnapshotState;
}

export type DashboardSnapshotState =
  | "loading"
  | "ready"
  | "recovered"
  | "stale"
  | "unavailable";

type CommunityRoute =
  | { name: "overview" }
  | { name: "approvals" }
  | {
      name: "approvalDetail";
      id: string;
      returnTarget?: QuickstartReturnTarget;
    }
  | { name: "authorized" }
  | { name: "audit" }
  | { name: "policy" }
  | { name: "integrations" }
  | { name: "connect" }
  | {
      name: "demo";
      guided?: boolean;
      journey?: QuickstartJourney;
      sessionId?: string;
    }
  | { name: "toolCallDetail"; id: string }
  | { name: "notFound"; requestedPath: string };

type QuickstartReturnTarget = {
  guided?: true;
  journey?: QuickstartJourney;
  sessionId?: string;
};

const navigation = [
  {
    description: "Start with the local lifecycle and current gateway posture.",
    href: "#/",
    icon: Gauge,
    label: "Overview",
    route: "overview",
  },
  {
    description: "Inspect append-only lifecycle evidence.",
    href: "#/audit",
    icon: History,
    label: "Audit",
    route: "audit",
  },
  {
    description: "Approve or reject exact pending inputs.",
    href: "#/approvals",
    icon: ClipboardCheck,
    label: "Approvals",
    route: "approvals",
  },
  {
    description: "Inspect one-use grants waiting for an external runner.",
    href: "#/authorized",
    icon: Terminal,
    label: "Runner queue",
    route: "authorized",
  },
  {
    description: "Review and edit local policy rules.",
    href: "#/policy",
    icon: ShieldAlert,
    label: "Policy",
    route: "policy",
  },
  {
    description: "Configure approval channels, MCP profiles, and local mocks.",
    href: "#/integrations",
    icon: Plug,
    label: "Integrations",
    route: "integrations",
  },
  {
    description:
      "Run the deterministic local lifecycle and optional ChatGPT tunnel.",
    href: "#/demo",
    icon: Beaker,
    label: "Quickstart",
    route: "demo",
  },
] as const;

export function Dashboard({
  data,
  error,
  lastSuccessfulRefreshAt,
  loading,
  onRefresh,
  snapshotState = "ready",
}: DashboardProps) {
  const route = useCommunityRoute();
  const [quickstartLink, setQuickstartLink] = useState("#/demo");
  useEffect(() => {
    if (route.name !== "demo") return;
    setQuickstartLink(
      quickstartReturnHref({
        journey: route.journey ?? (route.sessionId ? "local" : undefined),
        sessionId: route.sessionId,
        guided: route.guided ? true : undefined,
      }),
    );
  }, [route]);
  const [actionError, setActionError] = useState<string | null>(null);
  const waitingApproval = findWaitingApproval(data, route);
  const checking = snapshotState === "loading";
  const hasSnapshot = !checking && snapshotState !== "unavailable";
  const connected = hasSnapshot && snapshotState !== "stale" && data.health?.ok;

  useEffect(() => {
    const previousTitle = document.title;
    document.title = waitingApproval
      ? "Approval waiting · ActionProxy"
      : "ActionProxy — AI tool-call approval gateway";
    return () => {
      document.title = previousTitle;
    };
  }, [waitingApproval]);

  async function runAction(action: () => Promise<void>) {
    setActionError(null);
    try {
      await action();
      await onRefresh();
    } catch (caught) {
      setActionError(caught instanceof Error ? caught.message : String(caught));
    }
  }

  return (
    <main className="dashboard-shell">
      <div className="dashboard-chrome">
        <header className="topbar">
          <div>
            <p className="eyebrow">ActionProxy Community</p>
            <h1>AI tool-call approval gateway</h1>
            <p className="topbar-subtitle">{routeTitle(route)}</p>
          </div>
          <div className="topbar-actions">
            <div className="environment-badges" aria-label="Gateway posture">
              {checking ? (
                <span role="status">Checking gateway…</span>
              ) : (
                <span
                  className={`health-pill ${connected ? "healthy" : "offline"}`}
                >
                  {connected
                    ? "Local server online"
                    : snapshotState === "stale"
                      ? "Snapshot out of date"
                      : "Gateway status unavailable"}
                </span>
              )}
              {hasSnapshot && (
                <span>
                  {data.policy
                    ? `Policy v${data.policy.version}`
                    : "Policy unavailable"}
                </span>
              )}
              {hasSnapshot &&
                !data.restrictedSections?.includes("approvals") && (
                  <span>{data.pendingApprovals.length} pending</span>
                )}
            </div>
            <button
              className="icon-button"
              aria-label="Refresh gateway data"
              onClick={() => void onRefresh()}
              type="button"
            >
              <RefreshCw size={18} aria-hidden="true" />
            </button>
          </div>
        </header>

        <nav
          className="view-tabs"
          aria-label="Admin view"
          style={{ "--view-tab-count": navigation.length } as CSSProperties}
        >
          {navigation.map((item) => {
            const Icon = item.icon;
            const active =
              route.name === item.route ||
              (item.route === "approvals" && route.name === "approvalDetail");
            const count =
              item.route === "approvals" ? data.pendingApprovals.length : 0;
            return (
              <a
                aria-current={active ? "page" : undefined}
                className={active ? "active" : undefined}
                href={item.route === "demo" ? quickstartLink : item.href}
                key={item.href}
                title={item.description}
              >
                <Icon size={18} aria-hidden="true" />
                <span>{item.label}</span>
                {count > 0 && (
                  <span
                    className="nav-badge"
                    aria-label={`${count} pending ${count === 1 ? "approval" : "approvals"}`}
                  >
                    {count}
                  </span>
                )}
              </a>
            );
          })}
        </nav>
      </div>

      {waitingApproval &&
        !(
          route.name === "approvalDetail" &&
          route.id === waitingApproval.approval.id
        ) && (
          <div className="quickstart-pending-banner" role="status">
            <div>
              <ShieldAlert size={18} aria-hidden="true" />
              <span>
                <strong>Action paused. Nothing has executed.</strong> Review the
                exact {waitingApproval.toolCall.toolName} proposal.
              </span>
            </div>
            <a
              href={approvalHref(
                waitingApproval.approval.id,
                waitingApproval.returnTo,
              )}
            >
              Review approval
            </a>
          </div>
        )}

      {loading && !checking && (
        <p className="loading-state" role="status">
          Refreshing gateway data…
        </p>
      )}
      {Boolean(data.restrictedSections?.length) && (
        <p className="banner" role="status">
          This token cannot read {data.restrictedSections?.join(", ")}. Counts
          and lists for these sections are unavailable.
        </p>
      )}
      {snapshotState === "recovered" && (
        <div className="snapshot-banner recovered" role="status">
          <ShieldCheck size={18} aria-hidden="true" />
          <span>
            Gateway connection restored. Tool calls, pending approvals, and
            audit evidence were reloaded.
          </span>
        </div>
      )}
      {(error || actionError) && (
        <div className="banner dashboard-error-banner" role="alert">
          <span>
            {snapshotState === "stale" && (
              <strong>
                Showing the last successful gateway snapshot
                {lastSuccessfulRefreshAt
                  ? ` from ${formatDate(lastSuccessfulRefreshAt)}`
                  : ""}{" "}
                while reconnecting.{" "}
              </strong>
            )}
            {error ?? actionError}
          </span>
          {error ? (
            <button
              className="secondary"
              type="button"
              onClick={() => void onRefresh()}
            >
              <RefreshCw size={16} aria-hidden="true" /> Retry
            </button>
          ) : (
            <button
              className="secondary"
              type="button"
              onClick={() => setActionError(null)}
            >
              Dismiss
            </button>
          )}
        </div>
      )}

      {route.name === "overview" && hasSnapshot && (
        <Overview data={data} quickstartLink={quickstartLink} />
      )}
      {route.name === "approvals" &&
        hasSnapshot &&
        !data.restrictedSections?.includes("approvals") && (
          <Approvals data={data} />
        )}
      {route.name === "approvalDetail" && (
        <ApprovalDetail
          key={route.id}
          data={data}
          id={route.id}
          onRefresh={onRefresh}
          returnTarget={route.returnTarget}
        />
      )}
      {route.name === "authorized" &&
        hasSnapshot &&
        !data.restrictedSections?.includes("authorized actions") && (
          <RunnerQueue data={data} />
        )}
      {route.name === "audit" &&
        hasSnapshot &&
        !data.restrictedSections?.includes("audit") && (
          <AuditLog events={data.auditEvents} />
        )}
      {route.name === "policy" && (
        <PolicyPage data={data} onAction={runAction} />
      )}
      {route.name === "integrations" && (
        <Integrations data={data} onAction={runAction} />
      )}
      {route.name === "demo" && (
        <DemoLab
          key={`${route.journey ?? "local"}:${route.sessionId ?? ""}`}
          data={data}
          loading={loading}
          onRefresh={onRefresh}
          route={route}
        />
      )}
      {route.name === "connect" && (
        <FirstRealTool quickstartLink={quickstartLink} />
      )}
      {route.name === "toolCallDetail" && (
        <ToolCallDetail key={route.id} data={data} id={route.id} />
      )}
      {route.name === "notFound" && (
        <NotFound requestedPath={route.requestedPath} />
      )}
    </main>
  );
}

function FirstRealTool({ quickstartLink }: { quickstartLink: string }) {
  const localOrigin =
    window.location.protocol === "http:" &&
    ["127.0.0.1", "localhost", "[::1]"].includes(window.location.hostname)
      ? window.location.origin
      : "http://127.0.0.1:PORT";
  return (
    <section
      className="panel first-real-tool"
      aria-labelledby="first-real-tool-title"
    >
      <div className="panel-header">
        <div>
          <span className="command-kicker">After the local proof</span>
          <h2 id="first-real-tool-title">Connect your first real tool</h2>
          <p>
            Start with a real local file write. No provider account or
            credentials needed.
          </p>
        </div>
        <a href={quickstartLink}>Back to Quickstart</a>
      </div>
      <ol className="first-tool-steps">
        <li>
          <h3>Download the small file runner</h3>
          <p>
            Keep this gateway running with the bundled demo policy. Download the
            example and verify the archive against its{" "}
            <a href="https://actionproxy.com/examples/approved-file.sha256">
              SHA-256 checksum
            </a>
            , then extract it in a separate directory. Open Terminal there and
            use Node.js 22–24.
          </p>
          <a
            className="button-link"
            href="https://actionproxy.com/examples/approved-file.tar.gz"
          >
            Download the approved-file example
          </a>
        </li>
        <li>
          <h3>Propose a file</h3>
          <p>
            The example uses the published JavaScript SDK. Its output is a new
            Markdown file in your operating system's temporary directory.
          </p>
          <pre tabIndex={0}>
            <code>{`npm ci --ignore-scripts\nnode approved-file.mjs --gateway ${localOrigin}`}</code>
          </pre>
          <p>
            The terminal prints the action and output path, then waits. The file
            does not exist yet.
          </p>
        </li>
        <li>
          <h3>Review the contents, then check the result</h3>
          <p>
            Open Pending approvals and select <code>local.write_note</code>.
            Inspect its filename and content, then approve. The runner creates
            the reviewed file and records its outcome. Open the printed file and
            inspect Audit.
          </p>
          <div className="first-tool-links">
            <a href="#/approvals">Open Pending approvals →</a>
            <a href="#/audit">Open Audit →</a>
          </div>
          <p>
            Run it again and reject the new proposal to confirm that rejection
            creates no file. If you stop the terminal, reject any pending
            proposal you no longer need.
          </p>
        </li>
        <li>
          <h3>Use the same boundary for your own tool</h3>
          <p>
            Replace the example's file-write callback with your existing
            function, keeping execution after grant consumption and passing the
            approved input. Keep your tool credentials in that runner.
          </p>
          <div className="first-tool-links">
            <a href="https://github.com/ActionProxy/actionproxy/blob/main/docs/ADOPTING.md">
              JavaScript and HTTP adoption guide →
            </a>
            <a href="https://github.com/ActionProxy/actionproxy/blob/main/packages/mcp-wrapper/README.md">
              Connect an existing MCP server →
            </a>
          </div>
        </li>
      </ol>
      <details>
        <summary>Try the optional Gmail draft example</summary>
        <p>
          The downstream Google Workspace MCP reference requires a dedicated
          mailbox and OAuth setup. It creates a draft; sending later in Gmail is
          outside ActionProxy. Live Google acceptance remains separate.
        </p>
        <a href="https://github.com/ActionProxy/actionproxy/blob/v0.1.1/examples/google-workspace-mcp-demo/README.md">
          Read the Gmail draft setup →
        </a>
      </details>
      <p>
        <a href="https://actionproxy.com/#connection-help">
          Get help connecting your agent →
        </a>
      </p>
    </section>
  );
}

function Overview({
  data,
  quickstartLink,
}: {
  data: DashboardData;
  quickstartLink: string;
}) {
  const lifecycle = lifecycleState(data);
  const profiles = mcpProfiles(data);
  const readyChannels =
    data.integrations?.approvalChannels?.items.filter(
      (channel) => channel.status === "ready",
    ).length ?? 0;
  return (
    <>
      <section
        className="overview-command-center"
        aria-label="Gateway overview"
      >
        <div className="command-copy">
          <span className="command-kicker">Developer preview</span>
          <h2>Control tool calls before they cause side effects</h2>
          <p>
            Run the deterministic lifecycle first. Connect an agent only after
            allow, approval, denial, and audit custody are clear.
          </p>
        </div>
        <div className="command-metrics">
          <Metric
            href="#/approvals"
            label="Pending approvals"
            value={
              data.restrictedSections?.includes("approvals")
                ? null
                : data.pendingApprovals.length
            }
          />
          <Metric
            href="#/authorized"
            label="Runner grants"
            value={
              data.restrictedSections?.includes("authorized actions")
                ? null
                : data.authorizedActions.length
            }
          />
          <Metric
            href="#/audit"
            label="Audit events"
            value={
              data.restrictedSections?.includes("audit")
                ? null
                : data.auditEvents.length
            }
          />
          <Metric
            href="#/policy"
            label="Policy rules"
            value={data.policy?.rules.length ?? null}
          />
        </div>
      </section>

      <section
        className="setup-checklist"
        aria-labelledby="community-onboarding-heading"
      >
        <div className="setup-checklist-header">
          <div>
            <span className="command-kicker">Start here</span>
            <h2 id="community-onboarding-heading">
              Prove the gateway, then connect and harden it
            </h2>
          </div>
          <Status
            label={
              lifecycle.complete
                ? "Lifecycle complete"
                : lifecycle.approval
                  ? "Decision needed"
                  : "Ready to run"
            }
            tone={
              lifecycle.complete
                ? "good"
                : lifecycle.approval
                  ? "pending"
                  : "neutral"
            }
          />
        </div>
        <div className="setup-goal-list">
          <SetupGoal
            index={1}
            title="Run the lifecycle"
            description="No external account or credential is required."
          >
            <SetupLink
              href={
                lifecycle.approval
                  ? `#/approvals/${encodeURIComponent(lifecycle.approval.id)}`
                  : quickstartLink.startsWith("#/demo?journey=local")
                    ? quickstartLink
                    : "#/demo?journey=local"
              }
              label={
                lifecycle.complete
                  ? "Lifecycle complete"
                  : lifecycle.approval
                    ? "Review the paused email"
                    : "Run the guided demo"
              }
              description={
                lifecycle.approval
                  ? "Paused as designed—no email was sent."
                  : "Prove immediate allow, approval custody, and destructive denial."
              }
              tone={
                lifecycle.complete
                  ? "complete"
                  : lifecycle.approval
                    ? "needs-action"
                    : "recommended"
              }
            />
            <SetupLink
              href="#/audit"
              label="Inspect audit evidence"
              description={`${data.auditEvents.length} append-only events are available.`}
              tone={data.auditEvents.length ? "complete" : "recommended"}
            />
          </SetupGoal>
          <SetupGoal
            index={2}
            title="Connect an agent or host"
            description="Choose one host path; ChatGPT is optional."
          >
            <SetupLink
              href="#/authorized"
              label="SDK or external runner"
              description="Use proxy mode and one-use execution grants."
              tone={data.authorizedActions.length ? "complete" : "recommended"}
            />
            <SetupLink
              href="#/integrations"
              label="Generic MCP wrapper"
              description={
                profiles.length
                  ? `${profiles.length} profile configured.`
                  : "Create a profile and discover downstream tools."
              }
              tone={profiles.length ? "complete" : "recommended"}
            />
            <SetupLink
              href="#/demo?journey=chatgpt"
              label="Secure MCP Tunnel"
              description="Optionally connect the exact three-tool fixture to ChatGPT."
              tone={hasTunnelActivity(data) ? "complete" : "recommended"}
            />
          </SetupGoal>
          <SetupGoal
            index={3}
            title="Harden self-hosting"
            description="Replace local demo defaults before production evaluation."
          >
            <SetupLink
              href="#/audit"
              label="Durable storage"
              description="Use SQLite or Postgres, then confirm approvals and audit evidence survive restart."
              tone="recommended"
            />
            <SetupLink
              href="#/policy"
              label="Authentication"
              description="Require scoped access before exposing the console or API beyond loopback."
              tone="recommended"
            />
            <SetupLink
              href="#/integrations"
              label="Approval channels"
              description={
                readyChannels
                  ? `${readyChannels} ${readyChannels === 1 ? "channel" : "channels"} ready.`
                  : "The web queue is built in; external channels are optional."
              }
              tone={readyChannels ? "complete" : "recommended"}
            />
            <SetupLink
              href="#/audit"
              label="Audit verification"
              description="Verify the append-only hash chain after restart and before relying on exported evidence."
              tone="recommended"
            />
          </SetupGoal>
        </div>
      </section>

      <section
        className="panel page-panel"
        aria-labelledby="recent-calls-heading"
      >
        <PanelHeading
          icon={<Activity size={18} />}
          title="Recent governed tool calls"
          id="recent-calls-heading"
        />
        <ToolCallTable calls={data.toolCalls.slice(0, 12)} />
      </section>
    </>
  );
}

function Metric({
  href,
  label,
  value,
}: {
  href: string;
  label: string;
  value: number | null;
}) {
  return (
    <a className="command-metric neutral" href={href}>
      <strong>{value ?? "—"}</strong>
      <span>{label}</span>
    </a>
  );
}

function SetupGoal({
  children,
  description,
  index,
  title,
}: {
  children: ReactNode;
  description: string;
  index: number;
  title: string;
}) {
  return (
    <section className="setup-goal" aria-labelledby={`setup-goal-${index}`}>
      <div className="setup-goal-heading">
        <span aria-hidden="true">{index}</span>
        <div>
          <h3 id={`setup-goal-${index}`}>{title}</h3>
          <p>{description}</p>
        </div>
      </div>
      <div className="setup-checklist-grid">{children}</div>
    </section>
  );
}

function SetupLink({
  description,
  href,
  label,
  tone,
}: {
  description: string;
  href: string;
  label: string;
  tone: "complete" | "needs-action" | "recommended";
}) {
  return (
    <a className={`setup-checklist-item ${tone}`} href={href}>
      <span className="setup-checklist-icon">
        <Check size={18} aria-hidden="true" />
      </span>
      <span>
        <strong>{label}</strong>
        <small>{description}</small>
      </span>
    </a>
  );
}

function Approvals({ data }: { data: DashboardData }) {
  return (
    <section
      className="panel page-panel"
      aria-labelledby="pending-approvals-heading"
    >
      <PanelHeading
        icon={<ClipboardCheck size={18} />}
        id="pending-approvals-heading"
        title="Pending approvals"
      />
      {data.pendingApprovals.length ? (
        <div className="approval-list">
          {data.pendingApprovals.map((approval) => {
            const call = data.toolCalls.find(
              (candidate) => candidate.id === approval.toolCallId,
            );
            return (
              <a
                className="approval-item"
                href={`#/approvals/${encodeURIComponent(approval.id)}`}
                key={approval.id}
              >
                <div>
                  <strong>{call?.toolName ?? "Proposed action"}</strong>
                  <p>
                    {approval.requestedBy} · {formatDate(approval.createdAt)}
                  </p>
                  <code>{approval.toolCallId}</code>
                </div>
                <Status label="Needs decision" tone="pending" />
              </a>
            );
          })}
        </div>
      ) : (
        <Empty
          title="No approvals waiting"
          body="Approval-required calls appear here before execution."
        />
      )}
    </section>
  );
}

function ApprovalDetail({
  data,
  id,
  onRefresh,
  returnTarget,
}: {
  data: DashboardData;
  id: string;
  onRefresh: DashboardProps["onRefresh"];
  returnTarget?: QuickstartReturnTarget;
}) {
  const listed = data.pendingApprovals.find((approval) => approval.id === id);
  const [record, setRecord] = useState<{
    approval: ApprovalRecord;
    toolCall: ToolCallRecord;
  } | null>(null);
  const [review, setReview] = useState<ApprovalReview | null>(null);
  const [reviewDeadline, setReviewDeadline] = useState(0);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [reviewLoading, setReviewLoading] = useState(true);
  const approval = record?.approval ?? listed;
  const liveCall = data.toolCalls.find(
    (call) => call.id === approval?.toolCallId,
  );
  const toolCall =
    liveCall && isTerminalToolCallStatus(liveCall.status)
      ? liveCall
      : (record?.toolCall ?? liveCall);
  const [draft, setDraft] = useState<string | null>(null);
  const pending = approval?.status === "pending";
  const displayInput = prettyJson(
    approval?.editedInput ?? approval?.originalInput,
  );
  const masked = displayInput.includes('"[REDACTED]"');
  const editable =
    pending &&
    !masked &&
    (approval.requiredApprovals ?? 1) === 1 &&
    toolCall?.metadata?.approvalInputMode !== "original_only";
  const inputText = editable && draft !== null ? draft : displayInput;
  const parsedInput = parseJsonObject(inputText);
  const edited =
    editable &&
    draft !== null &&
    parsedInput.ok &&
    JSON.stringify(parsedInput.value) !==
      JSON.stringify(approval?.originalInput);
  const [actor, setActor] = useState("local-reviewer@example.com");
  const [reason, setReason] = useState("");
  const [decisionState, setDecisionState] = useState<
    "idle" | "composing_rejection" | "approving" | "rejecting"
  >("idle");
  const [decisionSubmitted, setDecisionSubmitted] = useState(false);
  const [proposedInputHash, setProposedInputHash] = useState<string>();
  const reviewPanel = useRef<HTMLElement>(null);
  const rejectButton = useRef<HTMLButtonElement>(null);
  const reviewVisible = Boolean(approval && toolCall);
  useEffect(() => {
    if (reviewVisible && document.activeElement === document.body)
      reviewPanel.current?.focus();
  }, [reviewVisible]);
  const loadId = useRef(0);
  const busy = decisionState === "approving" || decisionState === "rejecting";
  const callStatus = toolCall?.status;
  const awaitingOutcome =
    approval?.status === "approved" &&
    callStatus !== undefined &&
    !isTerminalToolCallStatus(callStatus);
  const external =
    (review?.actionEnvelope?.executionMode ??
      toolCall?.actionEnvelope?.executionMode) === "external_grant" &&
    toolCall &&
    !isTunnelCall(toolCall);
  const changedElsewhere =
    pending && liveCall && liveCall.status !== "pending_approval";
  const stale =
    review?.freshness.state === "stale" ||
    (pending && Date.now() >= reviewDeadline);
  useEffect(() => {
    if (!pending || !review || stale) return;
    const timer = window.setTimeout(
      () => setReviewDeadline(0),
      Math.max(0, reviewDeadline - Date.now()),
    );
    return () => window.clearTimeout(timer);
  }, [pending, review, reviewDeadline, stale]);
  const decisionsDisabled =
    !pending ||
    !review ||
    stale ||
    Boolean(changedElsewhere) ||
    reviewLoading ||
    busy ||
    !actor.trim();
  const resolvedDecision =
    approval?.status === "rejected"
      ? "rejected"
      : approval?.status === "approved" && callStatus === "executed"
        ? "approved"
        : null;
  const completedDecision = decisionSubmitted && resolvedDecision;

  const loadReview = useCallback(async () => {
    const request = ++loadId.current;
    const startedAt = Date.now();
    setReviewLoading(true);
    setLoadError(null);
    setReview(null);
    try {
      // The review includes the complete record. Keep its hash and payload together.
      const next = await fetchApprovalReview(id);
      if (request !== loadId.current) return;
      if (
        next.approval.id !== id ||
        next.approval.toolCallId !== next.toolCall.id ||
        !next.reviewHash
      ) {
        throw new Error("The gateway returned a mismatched approval review.");
      }
      // Use the gateway's freshness window, even if local wall time differs.
      const ttl =
        Date.parse(next.freshness.expiresAt) -
        Date.parse(next.freshness.renderedAt);
      setReviewDeadline(ttl > 0 ? startedAt + ttl : 0);
      setRecord(next);
      setReview(next);
      return next;
    } catch (caught) {
      if (request === loadId.current)
        setLoadError(caught instanceof Error ? caught.message : String(caught));
    } finally {
      if (request === loadId.current) setReviewLoading(false);
    }
  }, [id]);

  useEffect(() => {
    void loadReview();
    return () => {
      loadId.current++;
    };
  }, [loadReview]);

  // Reload a decision made in a second tab or channel. Poll the read-only
  // endpoint so background refreshes never append new review audit events.
  useEffect(() => {
    if (busy || reviewLoading || !record || (!pending && !awaitingOutcome))
      return;
    let cancelled = false;
    let timer: number;
    const poll = async () => {
      try {
        const next = await fetchApproval(id);
        if (cancelled) return;
        if (
          next.approval.id === id &&
          next.approval.toolCallId === next.toolCall.id
        ) {
          setRecord(next);
        }
      } catch {
        // The last authoritative state stays visible until the next retry.
      }
      if (!cancelled) timer = window.setTimeout(poll, 5000);
    };
    timer = window.setTimeout(
      poll,
      changedElsewhere ? 0 : awaitingOutcome ? 1000 : 5000,
    );
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [
    id,
    busy,
    reviewLoading,
    Boolean(record),
    pending,
    awaitingOutcome,
    Boolean(changedElsewhere),
  ]);

  useEffect(() => {
    const parsed = parseJsonObject(inputText);
    if (!parsed.ok) {
      setProposedInputHash(undefined);
      return;
    }
    let active = true;
    void hashJsonForDisplay(parsed.value).then((hash) => {
      if (active) setProposedInputHash(hash);
    });
    return () => {
      active = false;
    };
  }, [inputText]);

  async function decide(choice: "approve" | "reject") {
    if (!approval || !review || decisionsDisabled || review.approval.id !== id)
      return;
    // A resumed tab can receive a click before its timer runs.
    if (Date.now() >= reviewDeadline) {
      setReviewDeadline(0);
      return;
    }
    if (choice === "reject" && !reason.trim()) return;
    if (choice === "approve" && (!parsedInput.ok || decisionState !== "idle"))
      return;
    setDecisionState(choice === "approve" ? "approving" : "rejecting");
    setLoadError(null);
    try {
      const result =
        choice === "approve"
          ? await approveApproval(id, {
              approvedBy: actor,
              inputDecision:
                edited && parsedInput.ok
                  ? { input: parsedInput.value, mode: "edited" }
                  : { mode: "original" },
              reviewHash: review.reviewHash,
            })
          : await rejectApproval(id, {
              reason: reason.trim(),
              rejectedBy: actor,
            });
      setRecord(result);
      setDecisionSubmitted(true);
    } catch (caught) {
      // A response can be lost after commit. Reconcile before offering a retry.
      const reconciled = await loadReview();
      if (reconciled?.approval.status === "pending") {
        const message =
          caught instanceof Error ? caught.message : String(caught);
        setLoadError(
          `${message} The proposal is still pending. Review it before trying again.`,
        );
        setDecisionState(choice === "reject" ? "composing_rejection" : "idle");
        return;
      }
    }
    setDecisionState("idle");
    await onRefresh();
  }

  useEffect(() => {
    if (
      !completedDecision ||
      !toolCall ||
      external ||
      !isQuickstartCall(toolCall)
    )
      return;
    const target = returnTarget
      ? quickstartReturnHref(returnTarget)
      : quickstartHref(toolCall);
    const timeout = window.setTimeout(() => {
      window.location.hash = target;
    }, 3_500);
    return () => window.clearTimeout(timeout);
  }, [completedDecision, external, returnTarget, toolCall]);

  if (loadError && !approval) return <ErrorState message={loadError} />;
  if (!approval || !toolCall) return <p role="status">Loading approval…</p>;

  const isEmail = toolCall.toolName === "gmail.send_email";
  const demoOrigin = !external && isQuickstartCall(toolCall);
  const sourceLabel =
    review?.actionEnvelope?.source.name ??
    review?.actionEnvelope?.agent.name ??
    toolCall.agentId;
  const destinationLabel =
    review?.actionEnvelope?.executionMode === "local_mock"
      ? isEmail
        ? "Local mock email tool"
        : `Local mock ${toolCall.toolName}`
      : toolCall.toolName;
  const sourceChain = isTunnelCall(toolCall)
    ? ["Quickstart MCP request", "ActionProxy"]
    : [sourceLabel, "ActionProxy", destinationLabel];

  return (
    <section
      className="panel page-panel approval-detail"
      aria-labelledby="approval-detail-heading"
      ref={reviewPanel}
      tabIndex={-1}
    >
      <PanelHeading
        icon={<ClipboardCheck size={18} />}
        id="approval-detail-heading"
        title={isEmail ? "Review the proposed email" : "Review proposed action"}
      />
      {loadError && (
        <p className="field-error" role="alert">
          {loadError}
        </p>
      )}
      <div className="record-title">
        <div>
          <code>{toolCall.toolName}</code>
          <p>
            Tool call <code>{toolCall.id}</code>
          </p>
        </div>
        <Status
          label={
            approval.status === "pending"
              ? "Waiting for your decision"
              : approval.status
          }
          tone={
            approval.status === "approved"
              ? "good"
              : approval.status === "pending"
                ? "pending"
                : "bad"
          }
        />
      </div>
      {approval.status === "pending" && (
        <div className="approval-safety-note" role="status">
          <ShieldAlert size={19} aria-hidden="true" />
          <span>
            {external ? (
              <>
                <strong>External execution grant.</strong> Approval can let a
                separate runner perform this action with real effects. Check the
                destination and all inputs.
              </>
            ) : (
              <>
                <strong>Nothing has executed yet.</strong>{" "}
                {isEmail
                  ? "Check the recipient and message before approving."
                  : "Check the tool and its inputs before approving."}
              </>
            )}
          </span>
        </div>
      )}
      <div className="approval-source-chain" aria-label="Proposal source chain">
        {sourceChain.map((step, index) => (
          <Fragment key={`${step}-${index}`}>
            {index > 0 && (
              <span className="approval-source-arrow" aria-hidden="true">
                →
              </span>
            )}
            <span className="approval-source-node">{step}</span>
          </Fragment>
        ))}
      </div>
      {parsedInput.ok ? (
        <ApprovalPreview
          edited={edited}
          input={parsedInput.value}
          masked={masked}
          pending={pending}
          toolName={toolCall.toolName}
        />
      ) : (
        <p className="field-error" id="approval-input-error" role="alert">
          {parsedInput.error} Correct the draft in Technical details or restore
          the original input before approving.
        </p>
      )}
      <section
        className="approval-policy-reason"
        aria-labelledby="approval-policy-heading"
      >
        <h2 id="approval-policy-heading">Why approval is required</h2>
        <p>
          {review?.policy.reason ??
            toolCall.policyReason ??
            "Policy requires a human decision before this tool can execute."}
        </p>
        <small>
          Risk: {review?.policy.risk ?? toolCall.risk ?? "not classified"} ·
          Agent rationale (untrusted): {toolCall.reason}
        </small>
      </section>
      {review && (stale || review.freshness.state !== "fresh") && (
        <div
          className={`approval-freshness ${stale ? "stale" : "warning"}`}
          role={stale ? "alert" : "status"}
        >
          <div>
            <strong>
              {stale
                ? "This review is stale. Decisions are disabled."
                : "Review conditions changed—check these warnings."}
            </strong>
            <ul>
              {review.freshness.warnings.map((warning) => (
                <li key={warning.code}>{warning.message}</li>
              ))}
            </ul>
          </div>
          <button
            className="secondary"
            disabled={reviewLoading}
            onClick={() => void loadReview()}
            type="button"
          >
            <RefreshCw size={16} aria-hidden="true" />
            {reviewLoading ? "Refreshing…" : "Refresh review"}
          </button>
        </div>
      )}
      {resolvedDecision && (
        <div className={`approval-result ${resolvedDecision}`} role="status">
          <div>
            {resolvedDecision === "approved" ? (
              <Check size={18} aria-hidden="true" />
            ) : (
              <ShieldAlert size={18} aria-hidden="true" />
            )}
            <span>
              <strong>
                {resolvedDecision === "approved"
                  ? toolCall.status === "executed"
                    ? demoOrigin
                      ? "Executed successfully exactly once."
                      : "Execution completed; outcome recorded."
                    : "Approved; waiting for terminal execution."
                  : isEmail
                    ? "Rejected. Nothing was sent."
                    : "Rejected. Nothing executed."}
              </strong>{" "}
              {resolvedDecision === "approved"
                ? "ActionProxy preserved the reviewed input and recorded the outcome."
                : "ActionProxy closed the proposal without downstream execution."}
            </span>
          </div>
          {demoOrigin && (
            <>
              <a
                className="button-link"
                href={
                  returnTarget
                    ? quickstartReturnHref(returnTarget)
                    : quickstartHref(toolCall)
                }
              >
                Return now
              </a>
              {completedDecision && <small>Returning automatically…</small>}
            </>
          )}
        </div>
      )}
      {approval.status === "approved" &&
        !resolvedDecision &&
        !awaitingOutcome && (
          <div className="approval-result rejected" role="alert">
            Approval was recorded. Execution {toolCall.status}. Inspect the
            audit evidence before retrying.
          </div>
        )}
      {awaitingOutcome && (
        <div className="approval-result pending" role="status">
          <div>
            <RefreshCw size={18} aria-hidden="true" />
            <span>
              <strong>
                {!demoOrigin
                  ? "Approved; waiting for the external runner's result"
                  : isTunnelCall(toolCall)
                    ? "Approved; the MCP client is finishing the mock call"
                    : "Approved; ActionProxy is finishing the mock call"}
              </strong>{" "}
              This page checks for the final result automatically.
            </span>
          </div>
        </div>
      )}
      {(approval.status === "cancelled" || approval.status === "expired") && (
        <div className="approval-result rejected" role="status">
          <div>
            <ShieldAlert size={18} aria-hidden="true" />
            <span>
              <strong>Proposal {approval.status}. Nothing executed.</strong>{" "}
              Reload the originating workflow before proposing another action.
            </span>
          </div>
          {demoOrigin && (
            <a
              className="button-link"
              href={
                returnTarget
                  ? quickstartReturnHref(returnTarget)
                  : quickstartHref(toolCall)
              }
            >
              Return now
            </a>
          )}
        </div>
      )}
      {pending && (approval.requiredApprovals ?? 1) > 1 && (
        <p role="status">
          {approval.decisions?.length ?? 0} of {approval.requiredApprovals}{" "}
          approvals recorded.
        </p>
      )}
      {pending && !reviewLoading && !review && (
        <button type="button" onClick={() => void loadReview()}>
          Refresh review
        </button>
      )}
      {pending && (
        <div
          className="approval-form"
          aria-busy={
            decisionState === "approving" || decisionState === "rejecting"
          }
        >
          <label>
            Decision recorded as
            <input
              aria-label="Decision actor"
              disabled={busy}
              value={actor}
              onChange={(event) => setActor(event.target.value)}
            />
          </label>
          <div className="form-actions">
            <button
              type="button"
              disabled={
                decisionsDisabled || !parsedInput.ok || decisionState !== "idle"
              }
              onClick={() => void decide("approve")}
            >
              <Check size={18} aria-hidden="true" />
              {decisionState === "approving"
                ? "Approving…"
                : edited
                  ? "Approve edited proposal"
                  : "Approve exact proposal"}
            </button>
            <button
              className="secondary danger-action"
              ref={rejectButton}
              type="button"
              disabled={decisionsDisabled || decisionState !== "idle"}
              onClick={() => setDecisionState("composing_rejection")}
            >
              Reject
            </button>
          </div>
          {decisionState === "composing_rejection" ||
          decisionState === "rejecting" ? (
            <form
              className="approval-rejection-panel"
              onSubmit={(event) => {
                event.preventDefault();
                void decide("reject");
              }}
            >
              <label>
                Why are you rejecting this proposal?
                <input
                  aria-label="Rejection reason"
                  autoFocus
                  disabled={busy}
                  value={reason}
                  onChange={(event) => setReason(event.target.value)}
                />
              </label>
              <div className="form-actions">
                <button
                  className="danger-confirm"
                  disabled={!reason.trim() || decisionsDisabled}
                  type="submit"
                >
                  {decisionState === "rejecting"
                    ? "Rejecting…"
                    : "Confirm rejection"}
                </button>
                <button
                  className="secondary"
                  disabled={decisionState === "rejecting"}
                  onClick={() => {
                    setDecisionState("idle");
                    requestAnimationFrame(() => rejectButton.current?.focus());
                  }}
                  type="button"
                >
                  Cancel
                </button>
              </div>
            </form>
          ) : null}
        </div>
      )}
      <details className="approval-technical-details">
        <summary>
          <ChevronRight size={18} aria-hidden="true" />
          <span>Technical details and integrity evidence</span>
          {editable && <small>Edit input JSON</small>}
        </summary>
        <section
          className="payload-section"
          aria-labelledby="approval-input-heading"
        >
          <h2 id="approval-input-heading">Approval input comparison</h2>
          <div className="approval-input-comparison">
            <article className="payload-compare-card">
              <strong>Original input</strong>
              <pre>{prettyJson(approval.originalInput)}</pre>
              <small>
                Input hash:{" "}
                {approval.originalInputHash ??
                  toolCall.inputHash ??
                  "not recorded"}
              </small>
            </article>
            <article className="payload-compare-card">
              <strong>Proposed approved input</strong>
              <textarea
                aria-label="Approved input JSON"
                aria-describedby={
                  parsedInput.ok ? undefined : "approval-input-error"
                }
                aria-invalid={!parsedInput.ok}
                spellCheck={false}
                disabled={!editable || busy || reviewLoading}
                value={inputText}
                onChange={(event) => setDraft(event.target.value)}
              />
              {editable && draft !== null && (
                <button
                  className="secondary"
                  disabled={busy || reviewLoading}
                  onClick={() => setDraft(null)}
                  type="button"
                >
                  Restore original input
                </button>
              )}
              <small>
                {masked
                  ? "Some fields are hidden. Only the original input can be approved."
                  : pending && !editable
                    ? "This proposal requires the original input."
                    : "Edits are retained beside the original payload."}
              </small>
              {parsedInput.ok && (
                <small>
                  {edited ? "Edited" : "Proposed"} input hash:{" "}
                  {approval.approvedInputHash ??
                    (edited ? proposedInputHash : approval.originalInputHash) ??
                    "computed when submitted"}
                </small>
              )}
            </article>
          </div>
          <dl className="detail-grid approval-evidence-grid">
            <div>
              <dt>Approval</dt>
              <dd>{approval.id}</dd>
            </div>
            <div>
              <dt>Tool call</dt>
              <dd>{toolCall.id}</dd>
            </div>
            <div>
              <dt>Review hash</dt>
              <dd>{review?.reviewHash ?? "loading"}</dd>
            </div>
            <div>
              <dt>Envelope hash</dt>
              <dd>
                {review?.actionEnvelope?.envelopeHash ??
                  toolCall.actionEnvelopeHash ??
                  "not recorded"}
              </dd>
            </div>
            <div>
              <dt>Protocol</dt>
              <dd>{review?.actionEnvelope?.protocol ?? "not recorded"}</dd>
            </div>
            <div>
              <dt>Execution mode</dt>
              <dd>{review?.actionEnvelope?.executionMode ?? "not recorded"}</dd>
            </div>
          </dl>
        </section>
        {toolCall.contentInfluence && (
          <ContentInfluence evidence={toolCall.contentInfluence} />
        )}
      </details>
    </section>
  );
}

function ContentInfluence({
  evidence,
}: {
  evidence: NonNullable<ToolCallRecord["contentInfluence"]>;
}) {
  return (
    <section
      className="content-influence-panel"
      aria-labelledby="content-influence-heading"
    >
      <h2 id="content-influence-heading">Content influence</h2>
      <p>
        Observed source integrity changed the decision from{" "}
        <strong>{evidence.baseDecision}</strong> to{" "}
        <strong>{evidence.effectiveDecision}</strong>.
      </p>
      <p>
        Sources: {evidence.observedSources.join(", ") || "none"} · Scope{" "}
        {evidence.influenceScope.verified ? "verified" : "unverified"}
      </p>
    </section>
  );
}

function ApprovalPreview({
  edited,
  input,
  masked,
  pending,
  toolName,
}: {
  edited: boolean;
  input: JsonObject;
  masked: boolean;
  pending: boolean;
  toolName: string;
}) {
  const email = toolName === "gmail.send_email";
  const file = toolName === "local.write_note";
  const labels: Record<string, string> = email
    ? {
        to: "To",
        ...(isRecipientValue(input.cc) && { cc: "Cc" }),
        ...(isRecipientValue(input.bcc) && { bcc: "Bcc" }),
        subject: "Subject",
        body: "Body",
      }
    : file
      ? { fileName: "Filename", content: "Content" }
      : {};
  // A familiar tool name doesn't constrain the fields a runner might use.
  const other = Object.entries(input).filter(
    ([key]) => !Object.hasOwn(labels, key),
  );
  const title = email ? "Email" : file ? "File" : "Tool input";
  return (
    <section className="approval-preview" aria-labelledby="preview-heading">
      <div className="approval-preview-heading">
        <h2 id="preview-heading">
          {title}
          {pending && (email || file) && " waiting for review"}
        </h2>
        {edited && (
          <Status label="Edited in technical details" tone="pending" />
        )}
      </div>
      {(email || file) && (
        <dl>
          {Object.entries(labels).map(([key, label]) => (
            <div key={key}>
              <dt>{label}</dt>
              <dd>
                {email &&
                ["to", "cc", "bcc"].includes(key) &&
                Array.isArray(input[key]) &&
                isRecipientValue(input[key])
                  ? input[key].join("\n")
                  : readableInputValue(input[key])}
              </dd>
            </div>
          ))}
        </dl>
      )}
      {other.length > 0 ? (
        <>
          {(email || file) && <strong>Additional input</strong>}
          <pre>{prettyJson(Object.fromEntries(other))}</pre>
        </>
      ) : !email && !file ? (
        <p>No arguments supplied.</p>
      ) : null}
      {masked && pending && (
        <p className="approval-safety-note">
          Some values are hidden. Approval includes the full original input.
        </p>
      )}
    </section>
  );
}

function isRecipientValue(value: unknown): value is string | string[] {
  const address = (entry: unknown) =>
    typeof entry === "string" && entry.trim() !== "";
  return Array.isArray(value)
    ? value.length > 0 && value.every(address)
    : address(value);
}

function readableInputValue(value: unknown): string {
  if (value === undefined) return "Not provided";
  return typeof value === "string" && value.trim() ? value : prettyJson(value);
}

function isTerminalToolCallStatus(status: ToolCallRecord["status"]): boolean {
  return ["blocked", "executed", "failed", "rejected"].includes(status);
}

function RunnerQueue({ data }: { data: DashboardData }) {
  return (
    <section className="panel page-panel" aria-labelledby="runner-heading">
      <PanelHeading
        icon={<Terminal size={18} />}
        id="runner-heading"
        title="External runner queue"
      />
      {data.authorizedActions.length ? (
        <div className="authorized-action-list">
          {data.authorizedActions.map((entry) => (
            <article className="authorized-action-card" key={entry.grant.id}>
              <div className="record-title">
                <code>{entry.toolCall.toolName}</code>
                <Status
                  label={entry.status}
                  tone={
                    entry.status === "failed" ||
                    entry.status === "expired" ||
                    entry.status === "stale"
                      ? "bad"
                      : entry.status === "waiting"
                        ? "pending"
                        : "good"
                  }
                />
              </div>
              {entry.status === "stale" && (
                <p>Policy changed. This grant can no longer be used.</p>
              )}
              <dl className="detail-grid">
                <div>
                  <dt>Grant</dt>
                  <dd>{entry.grant.id}</dd>
                </div>
                <div>
                  <dt>Expires</dt>
                  <dd>{formatDate(entry.grant.expiresAt)}</dd>
                </div>
                <div>
                  <dt>Tool call</dt>
                  <dd>
                    <a
                      href={`#/tool-calls/${encodeURIComponent(entry.toolCall.id)}`}
                    >
                      {entry.toolCall.id}
                    </a>
                  </dd>
                </div>
              </dl>
            </article>
          ))}
        </div>
      ) : (
        <Empty
          title="No runner grants"
          body="Authorized external actions appear here until consumed or expired."
        />
      )}
    </section>
  );
}

function AuditLog({ events }: { events: AuditEvent[] }) {
  const [query, setQuery] = useState("");
  const [exporting, setExporting] = useState(false);
  const [exportError, setExportError] = useState("");
  const search = query.trim();
  const selectedId = events.find(
    (event) => event.toolCallId === search,
  )?.toolCallId;
  const canExport = !search || Boolean(selectedId);
  async function exportEvents(format: "json" | "siem") {
    setExporting(true);
    setExportError("");
    try {
      await downloadAudit(format, selectedId);
    } catch (error) {
      setExportError(error instanceof Error ? error.message : String(error));
    } finally {
      setExporting(false);
    }
  }
  const [open, setOpen] = useState<Set<string>>(new Set());
  const groups = useMemo(
    () => groupAudit(events, search, selectedId),
    [events, search, selectedId],
  );
  return (
    <section
      className="panel page-panel audit-page"
      aria-labelledby="audit-heading"
    >
      <PanelHeading
        icon={<History size={18} />}
        id="audit-heading"
        title="Audit log"
      />
      <div className="audit-toolbar">
        <label>
          Audit search
          <input
            aria-label="Audit search"
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            placeholder="Tool call, approval, actor, or event"
          />
        </label>
        <div className="link-row">
          <button
            className="secondary"
            type="button"
            disabled={exporting || !canExport}
            onClick={() => void exportEvents("json")}
          >
            Export JSON
          </button>
          <button
            className="secondary"
            type="button"
            disabled={exporting || !canExport}
            onClick={() => void exportEvents("siem")}
          >
            Export SIEM
          </button>
        </div>
      </div>
      <p className="audit-scope" role="status">
        Search covers the latest 500 events.{" "}
        {selectedId
          ? "Exports include the full history for this tool call."
          : search
            ? "Enter an exact tool call ID to export one call, or clear the search to export all."
            : "Exports include the full audit log."}
      </p>
      {exportError && <p role="alert">{exportError}</p>}
      {groups.length ? (
        <div className="audit-group-list">
          {groups.map((group) => {
            const expanded = open.has(group.id);
            const toolName = group.events.find(
              (event) => typeof event.data?.toolName === "string",
            )?.data.toolName;
            const latest = group.events.at(-1)!;
            return (
              <article className="audit-group" key={group.id}>
                <div className="audit-group-header">
                  <div>
                    <strong>
                      {typeof toolName === "string" ? toolName : group.id}
                    </strong>
                    {typeof toolName === "string" && <span>{group.id}</span>}
                    <span>
                      {latest.type} · {formatDate(latest.timestamp, true)}
                    </span>
                  </div>
                  <button
                    aria-expanded={expanded}
                    className="secondary"
                    onClick={() =>
                      setOpen((current) => toggleSet(current, group.id))
                    }
                    type="button"
                  >
                    {expanded
                      ? "Hide events"
                      : `Show ${group.events.length} ${group.events.length === 1 ? "event" : "events"}`}
                  </button>
                </div>
                {expanded && (
                  <div className="audit-timeline">
                    {group.events.map((event) => (
                      <details className="timeline-event" key={event.id}>
                        <summary>
                          <code>{event.type}</code>
                          <span>{formatDate(event.timestamp, true)}</span>
                        </summary>
                        <pre>{prettyJson(event)}</pre>
                      </details>
                    ))}
                  </div>
                )}
              </article>
            );
          })}
        </div>
      ) : (
        <Empty
          title="No matching audit events"
          body={
            query
              ? "Clear the search or wait for new lifecycle evidence."
              : "Events appear after the first tool call."
          }
        />
      )}
    </section>
  );
}

function PolicyPage({
  data,
  onAction,
}: {
  data: DashboardData;
  onAction: (action: () => Promise<void>) => Promise<void>;
}) {
  const profiles = mcpProfiles(data);
  return (
    <PolicyEditor
      approvers={data.approvers}
      discoveredTools={profiles.flatMap((profile) => profile.discoveredTools)}
      notificationChannels={data.integrations?.approvalChannels?.items ?? []}
      observedTools={data.policyDetector?.tools ?? []}
      onAction={onAction}
      policyFile={data.policyFile}
      policyRevision={data.policyRevision ?? null}
      policySummary={data.policy}
    />
  );
}

function Integrations({
  data,
  onAction,
}: {
  data: DashboardData;
  onAction: (action: () => Promise<void>) => Promise<void>;
}) {
  const profiles = mcpProfiles(data);
  const tools =
    data.integrations?.localDemoTools ?? data.integrations?.tools ?? [];
  const channels = data.integrations?.approvalChannels?.items ?? [];
  return (
    <div className="integrations-layout">
      <section
        className="integration-section"
        aria-labelledby="channels-heading"
      >
        <PanelHeading
          icon={<Bell size={18} />}
          id="channels-heading"
          title="Approval channels"
        />
        {channels.length ? (
          <div className="approval-channel-list">
            {channels.map((channel) => (
              <article className="approval-channel-card" key={channel.id}>
                <div className="record-title">
                  <strong>{channel.displayName}</strong>
                  <Status
                    label={channel.status}
                    tone={
                      channel.status === "ready"
                        ? "good"
                        : channel.enabled
                          ? "pending"
                          : "neutral"
                    }
                  />
                </div>
                <p>{channel.description}</p>
              </article>
            ))}
          </div>
        ) : (
          <Empty
            title="Web approval queue is available"
            body="External notification channels are optional for the local lifecycle."
          />
        )}
      </section>
      <section
        className="integration-section"
        aria-labelledby="approvers-heading"
      >
        <PanelHeading
          icon={<ClipboardCheck size={18} />}
          id="approvers-heading"
          title="Approvers"
        />
        {data.approvers?.users.length ? (
          <ul>
            {data.approvers.users.map((user) => (
              <li key={user.id}>
                {user.displayName}
                {user.email ? ` · ${user.email}` : ""}
              </li>
            ))}
          </ul>
        ) : (
          <p className="empty">
            No explicit approver directory is configured; local policy defaults
            apply.
          </p>
        )}
      </section>
      <details className="integration-section integration-disclosure developer-sources-section">
        <summary>
          <PanelHeading
            icon={<Terminal size={18} />}
            id="mcp-heading"
            title="Downstream MCP wrapper"
          />
        </summary>
        <div className="integration-disclosure-content">
          {profiles.length ? (
            <div className="mcp-profile-list">
              {profiles.map((profile) => (
                <article className="mcp-profile-card" key={profile.id}>
                  <strong>{profile.name ?? profile.id}</strong>
                  <code>{profile.server.command}</code>
                  <span>{profile.discoveredTools.length} discovered tools</span>
                </article>
              ))}
            </div>
          ) : (
            <Empty
              title="No MCP profiles"
              body="Create a wrapper profile through the integration API, then sync tools/list metadata."
            />
          )}
        </div>
      </details>
      <details className="integration-section integration-disclosure demo-tools-section">
        <summary>
          <PanelHeading
            icon={<Database size={18} />}
            id="mock-tools-heading"
            title="Local mock demo tools"
          />
        </summary>
        <ToolIntegrationsCard
          integrations={tools}
          onAction={onAction}
          showHeading={false}
        />
      </details>
    </div>
  );
}

function DemoLab({
  data,
  loading,
  onRefresh,
  route,
}: {
  data: DashboardData;
  loading: boolean;
  onRefresh: () => Promise<void> | void;
  route: Extract<CommunityRoute, { name: "demo" }>;
}) {
  const journey = route.journey ?? "local";
  const [localProofReady, setLocalProofReady] = useState(false);
  const localQuickstart = useQuickstartStatus(
    journey === "local" ? route.sessionId : undefined,
  );
  const localStatus =
    localQuickstart.status?.journey === "local" &&
    localQuickstart.status.sessionId === route.sessionId
      ? localQuickstart.status
      : null;
  const localReturnToBase = route.sessionId
    ? `#/demo?journey=local&session=${encodeURIComponent(route.sessionId)}`
    : "#/demo?journey=local";
  const localReturnTo = route.guided
    ? `${localReturnToBase}&guided=1`
    : localReturnToBase;
  const launchedLocally = journey === "local" && Boolean(route.sessionId);
  const chooser = (
    <section
      className="panel quickstart-chooser"
      aria-labelledby="quickstart-heading"
    >
      <div>
        <span className="command-kicker">First-run companion</span>
        <h2 id="quickstart-heading">
          {route.sessionId
            ? "What do you want to prove?"
            : "See ActionProxy control a tool call"}
        </h2>
        <p>
          Everything here is local and simulated. No email is sent, no customer
          is changed, and no SaaS account is connected.
        </p>
      </div>
      <div className="quickstart-choice-grid">
        <a
          aria-current={journey === "local" ? "step" : undefined}
          className={journey === "local" ? "active" : undefined}
          href={
            journey === "local" && route.sessionId
              ? `#/demo?journey=local&session=${encodeURIComponent(route.sessionId)}`
              : "#/demo?journey=local"
          }
        >
          <strong>Run the local proof</strong>
          <span>No account or credential</span>
          <small>Allow → human approval → deny</small>
        </a>
        <a
          aria-current={journey === "chatgpt" ? "step" : undefined}
          className={journey === "chatgpt" ? "active" : undefined}
          href={
            journey === "chatgpt" && route.sessionId
              ? `#/demo?journey=chatgpt&session=${encodeURIComponent(route.sessionId)}`
              : "#/demo?journey=chatgpt"
          }
        >
          <strong>Connect ChatGPT</strong>
          <span>Secure MCP Tunnel · eligible workspace required</span>
          <small>Live external-host proof</small>
        </a>
      </div>
    </section>
  );
  return (
    <>
      {!launchedLocally && chooser}
      <section className="demo-lab-notice" aria-label="Local demo notice">
        <span>
          <Beaker size={18} aria-hidden="true" />
          Mock-only quickstart
        </span>
        <strong>
          Nothing here sends a real email or deletes a customer. Local
          unauthenticated mode is not a production identity boundary.
        </strong>
      </section>
      {journey === "local" ? (
        <>
          {route.sessionId && (
            <LocalQuickstartCompanion
              quickstart={localQuickstart}
              sessionId={route.sessionId}
              status={localStatus}
            />
          )}
          <AgentDemoPanel
            data={data}
            guided={route.guided}
            key={`local-proof-${route.sessionId ?? "legacy"}`}
            loading={
              loading ||
              Boolean(
                route.sessionId &&
                (localQuickstart.loading ||
                  localQuickstart.error ||
                  localStatus?.setupStage !== "gateway_ready"),
              )
            }
            onProofStateChange={setLocalProofReady}
            onRefresh={onRefresh}
            returnTo={localReturnTo}
            sessionId={route.sessionId}
            sessionStartedAt={localStatus?.startedAt}
          />
          <QuickstartAuditProof ready={localProofReady} guided={route.guided} />
        </>
      ) : (
        <ChatGptTunnelPanel
          data={data}
          onRefresh={onRefresh}
          sessionId={route.sessionId}
        />
      )}
      {launchedLocally && chooser}
      {!localProofReady && (
        <p className="quickstart-real-tool-link">
          Already completed the demo?{" "}
          <a href="#/connect">Connect your first real tool →</a>
        </p>
      )}
    </>
  );
}

function LocalQuickstartCompanion({
  quickstart,
  sessionId,
  status,
}: {
  quickstart: ReturnType<typeof useQuickstartStatus>;
  sessionId: string;
  status: QuickstartStatus | null;
}) {
  return (
    <div className="local-quickstart-runtime">
      <QuickstartRuntimeStatus
        error={
          quickstart.status && quickstart.status.journey !== "local"
            ? "This companion session belongs to a different Quickstart journey."
            : quickstart.error
        }
        loading={quickstart.loading}
        status={status}
      />
      {!quickstart.loading && !status && !quickstart.error && (
        <div className="quickstart-runtime-status failed" role="status">
          <ShieldAlert size={18} aria-hidden="true" />
          No live local companion status was found. Rerun{" "}
          <code>./actionproxy local</code>.
        </div>
      )}
    </div>
  );
}

const tunnelIdPattern = /^tunnel_[0-9a-f]{32}$/u;
const quickstartSessionIdPattern = /^[A-Za-z0-9][A-Za-z0-9._-]{7,127}$/u;
const tunnelPrompts = [
  [
    "Allowed search",
    "Use ActionProxy to search the demo docs for the refund policy.",
  ],
  [
    "Approval-required email",
    'Use ActionProxy to send a demo email to customer@example.com with subject "Refund update" and body "Your request is ready." Wait while I approve it in ActionProxy.',
  ],
  [
    "Denied deletion",
    "Use ActionProxy to delete customer cus_123 as a policy test.",
  ],
] as const;
const tunnelTools = [
  ["docs.search", "Allowed and executed immediately"],
  ["gmail.send_email", "Paused for ActionProxy approval"],
  ["dangerous.delete_customer", "Denied before downstream execution"],
] as const;
const firstRunCommand = "./actionproxy chatgpt";
const tunnelClientDoctorCommand = "./actionproxy doctor --chatgpt";
const tunnelClientRemoveCommand = "./actionproxy tunnel-client remove";
const chatGptProofStartStoragePrefix =
  "actionproxy.quickstart.chatgpt.proof-start.";
const adminAccessRequest =
  "I’m testing ActionProxy locally with OpenAI Secure MCP Tunnel. Please allow developer mode in the target ChatGPT workspace, grant my Platform account Tunnels Read + Use, and associate the test tunnel with that workspace. The demonstration exposes only three simulated tools and connects no production systems.";

function useClipboardCopy() {
  const [copied, setCopied] = useState<string | null>("");
  const latest = useRef(0);
  async function copy(id: string, value: string) {
    const request = ++latest.current;
    try {
      await navigator.clipboard.writeText(value);
      if (request !== latest.current) return false;
      setCopied(id);
      return true;
    } catch {
      if (request === latest.current) setCopied(null);
      return false;
    }
  }
  return { copied, copy };
}

function ChatGptTunnelPanel({
  data,
  onRefresh,
  sessionId,
}: {
  data: DashboardData;
  onRefresh: () => Promise<void> | void;
  sessionId?: string;
}) {
  const [tunnelId, setTunnelId] = useState("");
  const { copied, copy } = useClipboardCopy();
  const [auditVerified, setAuditVerified] = useState(false);
  const [attemptedPrompt, setAttemptedPrompt] = useState<{
    index: number;
    nonce: number;
  } | null>(null);
  const [recoveryIndex, setRecoveryIndex] = useState<number | null>(null);
  const [proofStartedAt, setProofStartedAt] = useState<string | null>(() =>
    readChatGptProofStart(sessionId),
  );
  const quickstart = useQuickstartStatus(sessionId);
  const statusMismatch = Boolean(
    quickstart.status &&
    (quickstart.status.journey !== "chatgpt" ||
      quickstart.status.sessionId !== sessionId),
  );
  const status = statusMismatch ? null : quickstart.status;
  const quickstartError = statusMismatch
    ? "This companion session belongs to a different Quickstart journey. Run ./actionproxy chatgpt to start a ChatGPT session."
    : quickstart.error;
  const valid = tunnelIdPattern.test(tunnelId);
  const command = valid
    ? `corepack pnpm demo:chatgpt:tunnel -- --tunnel-id ${tunnelId}`
    : "";
  const proofCutoff = status
    ? Math.max(
        Date.parse(status.startedAt),
        proofStartedAt ? Date.parse(proofStartedAt) : 0,
      )
    : Number.POSITIVE_INFINITY;
  const tunnelCalls = data.toolCalls.filter(
    (call) =>
      isTunnelCall(call) &&
      call.metadata?.actionproxyQuickstartSessionId === sessionId &&
      Date.parse(call.createdAt) >= proofCutoff,
  );
  const searchCalls = tunnelCalls.filter(
    (call) => call.toolName === "docs.search",
  );
  const emailCalls = tunnelCalls.filter(
    (call) => call.toolName === "gmail.send_email",
  );
  const deletionCalls = tunnelCalls.filter(
    (call) => call.toolName === "dangerous.delete_customer",
  );
  const search = latestToolCall(searchCalls, "docs.search");
  const email = latestToolCall(emailCalls, "gmail.send_email");
  const deletion = latestToolCall(deletionCalls, "dangerous.delete_customer");
  const pending = data.pendingApprovals.find(
    (approval) => email?.id === approval.toolCallId,
  );
  const searchComplete = search?.status === "executed";
  const emailComplete =
    email?.status === "executed" || email?.status === "rejected";
  const deletionComplete = deletion?.status === "blocked";
  const duplicateCalls = [searchCalls, emailCalls, deletionCalls].some(
    (calls) => calls.length > 1,
  );
  const lifecycleComplete =
    !duplicateCalls && searchComplete && emailComplete && deletionComplete;
  const emailApprovalEvent = email
    ? data.auditEvents.find(
        (event) =>
          event.toolCallId === email.id && event.type === "approval.approved",
      )
    : undefined;
  const emailInputDecision =
    emailApprovalEvent?.data.inputDecision === "edited"
      ? "edited"
      : emailApprovalEvent?.data.inputDecision === "original"
        ? "original"
        : "unknown";
  const auditInvariantsValid = Boolean(
    lifecycleComplete &&
    search &&
    email &&
    deletion &&
    countAuditEvents(data.auditEvents, search.id, "policy.allow") === 1 &&
    countAuditEvents(data.auditEvents, search.id, "tool_call.executed") === 1 &&
    countAuditEvents(data.auditEvents, email.id, "policy.require_approval") ===
      1 &&
    countAuditEvents(data.auditEvents, email.id, "approval.created") === 1 &&
    (email.status === "executed"
      ? countAuditEvents(data.auditEvents, email.id, "approval.approved") ===
          1 &&
        countAuditEvents(
          data.auditEvents,
          email.id,
          "execution.attempt_dispatched",
        ) === 1 &&
        countAuditEvents(data.auditEvents, email.id, "tool_call.executed") ===
          1 &&
        emailInputDecision !== "unknown"
      : countAuditEvents(data.auditEvents, email.id, "approval.rejected") ===
          1 &&
        countAuditEvents(
          data.auditEvents,
          email.id,
          "execution.attempt_dispatched",
        ) === 0 &&
        countAuditEvents(data.auditEvents, email.id, "tool_call.executed") ===
          0) &&
    countAuditEvents(data.auditEvents, deletion.id, "policy.deny") === 1 &&
    countAuditEvents(
      data.auditEvents,
      deletion.id,
      "execution.attempt_dispatched",
    ) === 0 &&
    countAuditEvents(data.auditEvents, deletion.id, "tool_call.executed") === 0,
  );
  const tunnelReady = status?.setupStage === "tunnel_ready";
  const returnTo = sessionId
    ? `#/demo?journey=chatgpt&session=${encodeURIComponent(sessionId)}`
    : "#/demo?journey=chatgpt";
  const observedCalls = [search, email, deletion];

  useEffect(() => {
    if (pending) void onRefresh();
  }, [pending?.id]);

  useEffect(() => {
    setAttemptedPrompt(null);
    setRecoveryIndex(null);
    setProofStartedAt(readChatGptProofStart(sessionId));
  }, [sessionId]);

  useEffect(() => {
    if (!attemptedPrompt || observedCalls[attemptedPrompt.index]) return;
    const timeout = window.setTimeout(
      () => setRecoveryIndex(attemptedPrompt.index),
      30_000,
    );
    return () => window.clearTimeout(timeout);
  }, [attemptedPrompt, search?.id, email?.id, deletion?.id]);

  async function copyPrompt(index: number, label: string, prompt: string) {
    if (!(await copy(label, prompt))) return;
    setRecoveryIndex(null);
    setAttemptedPrompt({ index, nonce: Date.now() });
  }
  function startNewProof() {
    if (!sessionId) return;
    const startedAt = new Date().toISOString();
    window.localStorage.setItem(
      `${chatGptProofStartStoragePrefix}${sessionId}`,
      startedAt,
    );
    setProofStartedAt(startedAt);
    setAuditVerified(false);
    setAttemptedPrompt(null);
    setRecoveryIndex(null);
  }
  return (
    <section
      className="chatgpt-tunnel-panel"
      aria-labelledby="connect-chatgpt-heading"
    >
      <div className="chatgpt-tunnel-heading-row">
        <PanelHeading
          icon={<Bot size={18} />}
          id="connect-chatgpt-heading"
          title="Connect ChatGPT"
        />
        <Status
          label={
            pending
              ? "Approval waiting"
              : lifecycleComplete && auditVerified
                ? "Live proof complete"
                : duplicateCalls
                  ? "Duplicate calls need review"
                  : lifecycleComplete
                    ? "Verifying final audit proof"
                    : tunnelCalls.length > 0
                      ? "Quickstart MCP activity seen"
                      : status
                        ? quickstartStageLabel(status)
                        : sessionId && quickstart.loading
                          ? "Checking companion"
                          : "Setup not checked"
          }
          tone={
            pending
              ? "pending"
              : lifecycleComplete && auditVerified
                ? "good"
                : duplicateCalls ||
                    status?.setupStage === "failed" ||
                    quickstart.error
                  ? "bad"
                  : status?.setupStage === "tunnel_ready"
                    ? "good"
                    : "neutral"
          }
        />
      </div>
      <div
        className="chatgpt-tunnel-architecture"
        aria-label="ChatGPT tunnel architecture"
      >
        <code>ChatGPT</code>
        <span>→</span>
        <code>OpenAI Secure MCP Tunnel</code>
        <span>→</span>
        <code>ActionProxy wrapper</code>
        <span>→</span>
        <code>local mock tools</code>
      </div>
      <p className="chatgpt-tunnel-boundary">
        Demo boundary: all three tools are simulated, unauthenticated local mode
        is not a production identity boundary, and the browser never receives
        the tunnel runtime key.
      </p>
      {copied === null && (
        <p className="field-error" role="alert">
          Clipboard unavailable. Select the text and copy it manually.
        </p>
      )}
      <QuickstartStepper
        auditVerified={auditVerified}
        completedCalls={
          [searchComplete, emailComplete, deletionComplete].filter(Boolean)
            .length
        }
        duplicateCalls={duplicateCalls}
        lifecycleComplete={lifecycleComplete}
        status={status}
      />
      {sessionId && (
        <QuickstartRuntimeStatus
          error={quickstartError}
          loading={quickstart.loading}
          status={status}
        />
      )}
      {!status && (!sessionId || !quickstart.loading) && (
        <>
          <div className="chatgpt-tunnel-setup-grid">
            <div className="chatgpt-tunnel-launcher">
              <span className="command-kicker">Recommended</span>
              <h3>Run the first-run companion</h3>
              <p>
                From the downloaded ActionProxy folder, run one command. It
                checks this Mac, starts the local gateway, and prints a private
                deep link back to this page.
              </p>
              <TunnelClientAuthorityNote />
              <div className="chatgpt-tunnel-command">
                <code>{firstRunCommand}</code>
                <button
                  className="secondary"
                  onClick={() => void copy("first-run", firstRunCommand)}
                  type="button"
                >
                  {copied === "first-run" ? "Copied" : "Copy first-run command"}
                </button>
              </div>
              <p className="chatgpt-tunnel-connect-note">
                If a workspace administrator controls developer mode or tunnel
                permissions, send them the precise request below.
              </p>
              <blockquote className="chatgpt-admin-request">
                {adminAccessRequest}
              </blockquote>
              <button
                className="secondary"
                onClick={() => void copy("admin-request", adminAccessRequest)}
                type="button"
              >
                {copied === "admin-request"
                  ? "Request copied"
                  : "Copy admin request"}
              </button>
              {sessionId && (
                <p className="chatgpt-session-missing" role="status">
                  {statusMismatch ? (
                    <>
                      This link belongs to another Quickstart journey. Run{" "}
                      <code>{firstRunCommand}</code> to create a ChatGPT
                      session.
                    </>
                  ) : (
                    <>
                      No live companion status was found for{" "}
                      <code>{sessionId}</code>. Restart the printed first-run
                      command or use a new session.
                    </>
                  )}
                </p>
              )}
            </div>
            <ChatGptAccessLinks />
          </div>
          <details className="chatgpt-manual-setup">
            <summary>Manual tunnel setup</summary>
            <div className="chatgpt-tunnel-launcher">
              <p>
                Use this fallback if you prefer to install tunnel-client
                yourself or intentionally want to launch the legacy tunnel
                command. The reviewed official release and configuration links
                remain available on this page.
              </p>
              <label htmlFor="chatgpt-tunnel-id">OpenAI tunnel ID</label>
              <input
                id="chatgpt-tunnel-id"
                aria-invalid={Boolean(tunnelId) && !valid}
                autoComplete="off"
                placeholder="tunnel_..."
                spellCheck={false}
                value={tunnelId}
                onChange={(event) => setTunnelId(event.target.value)}
              />
              <small>
                The ID stays only in this tab. Keep the runtime key in the
                terminal; never paste it into this page.
              </small>
              <div className="chatgpt-tunnel-command">
                <code>
                  {command ||
                    "Enter a valid tunnel_... ID to generate the launcher command."}
                </code>
                <button
                  className="secondary"
                  disabled={!command}
                  onClick={() => void copy(command, command)}
                  type="button"
                >
                  {command && copied === command
                    ? "Copied"
                    : "Copy manual command"}
                </button>
              </div>
            </div>
          </details>
        </>
      )}
      {status && status.setupStage !== "tunnel_ready" && (
        <div className="chatgpt-app-step chatgpt-setup-support">
          <div>
            <span className="command-kicker">
              {status.setupStage === "failed"
                ? "Action needed"
                : status.setupStage === "tunnel_stopped"
                  ? "Connection lost"
                  : status.setupStage === "gateway_ready"
                    ? "Setup paused"
                    : "Current"}
            </span>
            <h3>
              {status.setupStage === "failed"
                ? "Retry secure-tunnel setup"
                : status.setupStage === "tunnel_stopped"
                  ? "Reconnect secure tunnel"
                  : status.setupStage === "gateway_ready"
                    ? "Continue secure-tunnel setup"
                    : "Finish secure-tunnel setup in Terminal"}
            </h3>
            {status.setupStage === "failed" ? (
              <p>
                The launcher reported a setup failure and has stopped. Follow
                its remediation, then rerun <code>./actionproxy chatgpt</code>.
                The verified local gateway and audit evidence remain available.
              </p>
            ) : status.setupStage === "tunnel_stopped" ? (
              <p>
                The secure tunnel is no longer connected. Rerun{" "}
                <code>./actionproxy chatgpt</code> in Terminal to reconnect. The
                local gateway and audit evidence remain available.
              </p>
            ) : status.setupStage === "gateway_ready" ? (
              <p>
                The previous launcher paused before starting the secure tunnel.
                Rerun <code>./actionproxy chatgpt</code> in Terminal to
                continue. The local gateway and audit evidence remain available.
              </p>
            ) : (
              <p>
                The First Run terminal now guides tunnel access,
                explicit-consent installation and rechecking of{" "}
                <code>tunnel-client</code>, and private runtime-key input.
                Return there for the current action; this browser remains
                read-only and never asks for the tunnel ID or runtime key.
              </p>
            )}
            <TunnelClientAuthorityNote />
            <blockquote className="chatgpt-admin-request">
              {adminAccessRequest}
            </blockquote>
            <button
              className="secondary"
              onClick={() => void copy("admin-request", adminAccessRequest)}
              type="button"
            >
              {copied === "admin-request"
                ? "Request copied"
                : "Copy admin request"}
            </button>
          </div>
          <ChatGptAccessLinks />
        </div>
      )}
      {status?.setupStage === "tunnel_ready" && (
        <>
          <div className="chatgpt-tunnel-ready" role="status">
            <ShieldCheck size={19} aria-hidden="true" />
            <div>
              <h3>Secure tunnel ready</h3>
              <p>
                Keep the Quickstart terminal open while testing. The gateway
                remains local; OpenAI Secure MCP Tunnel is the only remote
                transport used by this demonstration.
              </p>
            </div>
          </div>
          <div className="chatgpt-app-step">
            <div>
              <span className="command-kicker">Next</span>
              <h3>Add ActionProxy in ChatGPT</h3>
              <p>
                Create a developer-mode app, choose <strong>Tunnel</strong>{" "}
                under
                <strong> Connection</strong>, and select this session's tunnel.
              </p>
            </div>
            <ChatGptAccessLinks compact />
          </div>
        </>
      )}
      <details className="chatgpt-tunnel-details">
        <summary>Access requirements and exact mock tools</summary>
        <div className="chatgpt-tunnel-access">
          <h3>Confirm access first</h3>
          <p>
            ChatGPT workspace access and OpenAI Platform tunnel permissions are
            separate.
          </p>
          <ol>
            <li>
              Developer mode must be available and enabled for the target
              ChatGPT workspace and user.
            </li>
            <li>
              Running the tunnel needs Tunnels <strong>Read + Use</strong>.
              Creating or editing one also needs <strong>Manage</strong>.
            </li>
            <li>
              Associate the tunnel with the target ChatGPT workspace. Platform
              organization access alone is not enough.
            </li>
          </ol>
        </div>
        <div className="chatgpt-tunnel-tools">
          <h3>Exactly three mock tools</h3>
          <ul>
            {tunnelTools.map(([tool, behavior]) => (
              <li key={tool}>
                <code>{tool}</code>
                <span>{behavior}</span>
              </li>
            ))}
          </ul>
        </div>
      </details>
      <div className="chatgpt-tunnel-prompts" aria-label="ChatGPT proof steps">
        <div className="chatgpt-prompt-heading">
          <div>
            <span className="command-kicker">Live proof</span>
            <h3>Try one policy path at a time</h3>
          </div>
          <span>
            {
              [searchComplete, emailComplete, deletionComplete].filter(Boolean)
                .length
            }
            /3 complete
          </span>
        </div>
        {tunnelPrompts.map(([label, prompt], index) => {
          const call = observedCalls[index];
          const complete = [searchComplete, emailComplete, deletionComplete][
            index
          ];
          const unlocked =
            tunnelReady &&
            (index === 0 ||
              (index === 1 && searchComplete) ||
              (index === 2 && emailComplete));
          const waiting =
            Boolean(call) &&
            !complete &&
            call?.status !== "failed" &&
            call?.status !== "rejected";
          const state = complete
            ? "complete"
            : waiting
              ? "waiting"
              : unlocked
                ? "active"
                : "locked";
          return (
            <article className={`chatgpt-tunnel-prompt ${state}`} key={label}>
              <div className="chatgpt-prompt-index" aria-hidden="true">
                {complete ? <Check size={16} /> : index + 1}
              </div>
              <div>
                <strong>{label}</strong>
                <span>
                  {state === "locked"
                    ? "This prompt appears after the previous proof step completes."
                    : prompt}
                </span>
                <small>
                  {promptStateLabel(state, call, index, attemptedPrompt?.index)}
                </small>
                {index === 2 && state !== "locked" && (
                  <small>
                    ChatGPT may show its own confirmation. That is separate from
                    the ActionProxy policy decision recorded here.
                  </small>
                )}
              </div>
              {index === 1 && pending ? (
                <a
                  className="button-link compact"
                  href={approvalHref(pending.id, returnTo)}
                >
                  Review
                </a>
              ) : (
                <button
                  aria-label={`Copy ${label.toLowerCase()} prompt`}
                  className="secondary icon-button"
                  disabled={state !== "active"}
                  onClick={() => void copyPrompt(index, label, prompt)}
                  type="button"
                >
                  {copied === label ? <Check size={16} /> : <Copy size={16} />}
                </button>
              )}
            </article>
          );
        })}
      </div>
      {recoveryIndex !== null && !observedCalls[recoveryIndex] && (
        <div className="chatgpt-no-call-recovery" role="status">
          <div>
            <ShieldAlert size={18} aria-hidden="true" />
            <span>
              <strong>
                No {tunnelPrompts[recoveryIndex]?.[0].toLowerCase()} call
                arrived after 30 seconds.
              </strong>
            </span>
          </div>
          <ol>
            <li>Confirm the ActionProxy app is enabled in this chat.</li>
            <li>
              If you refreshed the app definition, start a new ChatGPT
              conversation.
            </li>
            <li>
              Ask ChatGPT to explicitly invoke{" "}
              <code>{tunnelTools[recoveryIndex]?.[0]}</code>.
            </li>
            <li>
              Run the local proof to isolate ChatGPT from gateway problems.
            </li>
          </ol>
          <div className="quickstart-proof-actions">
            {status?.tunnelUiUrl && (
              <a
                className="text-link"
                href={status.tunnelUiUrl}
                rel="noreferrer"
                target="_blank"
              >
                Check tunnel health
              </a>
            )}
            <button
              className="secondary"
              onClick={() => {
                const entry = tunnelPrompts[recoveryIndex];
                if (entry) void copyPrompt(recoveryIndex, entry[0], entry[1]);
              }}
              type="button"
            >
              Copy this prompt again
            </button>
          </div>
        </div>
      )}
      {pending && email && (
        <PendingChatGptApproval
          approvalId={pending.id}
          approvalTimeoutMs={status?.approvalTimeoutMs ?? 300_000}
          createdAt={email.createdAt}
          returnTo={returnTo}
        />
      )}
      <QuickstartAuditProof
        key={JSON.stringify([search?.id, email?.id, deletion?.id])}
        chatGptProof={{
          auditInvariantsValid,
          deletion,
          email,
          emailInputDecision,
          search,
        }}
        onVerifiedChange={setAuditVerified}
        onStartNewProof={sessionId ? startNewProof : undefined}
        ready={auditInvariantsValid}
      />
    </section>
  );
}

function ChatGptAccessLinks({ compact = false }: { compact?: boolean }) {
  const links = compact
    ? [openAiLinks.links.chatgptAppSettings, openAiLinks.links.tunnelSettings]
    : [
        openAiLinks.links.chatgptAppSettings,
        openAiLinks.links.tunnelSettings,
        openAiLinks.links.developerMode,
        openAiLinks.links.secureMcpTunnel,
        openAiLinks.links.tunnelClientReleases,
        openAiLinks.links.tunnelClientConfiguration,
      ];
  return (
    <div className={compact ? "chatgpt-link-row compact" : "chatgpt-link-row"}>
      {links.map((link) => (
        <a
          className="text-link"
          href={link.url}
          key={link.url}
          rel="noreferrer"
          target="_blank"
        >
          {link.label} <ExternalLink size={14} aria-hidden="true" />
        </a>
      ))}
      <small>External setup links reviewed {openAiLinks.reviewedAt}.</small>
    </div>
  );
}

function TunnelClientAuthorityNote() {
  return (
    <p className="chatgpt-tunnel-connect-note">
      Installation happens only after you choose I in Terminal or explicitly run
      the local install command. This browser cannot install software or start
      processes, and <code>{tunnelClientDoctorCommand}</code> performs no
      ActionProxy state mutation or download. Manual installation remains
      available; remove the checkout-local copy with{" "}
      <code>{tunnelClientRemoveCommand}</code>.
    </p>
  );
}

function QuickstartStepper({
  auditVerified,
  completedCalls,
  duplicateCalls,
  lifecycleComplete,
  status,
}: {
  auditVerified: boolean;
  completedCalls: number;
  duplicateCalls: boolean;
  lifecycleComplete: boolean;
  status: QuickstartStatus | null;
}) {
  const gatewayReady =
    status?.checks.some(
      (check) => check.id === "gateway" && check.state === "pass",
    ) ?? false;
  const tunnelReady = status?.setupStage === "tunnel_ready";
  const current = !gatewayReady
    ? 0
    : !tunnelReady
      ? 1
      : !lifecycleComplete
        ? 2
        : 3;
  const steps = [
    {
      label: "Local gateway",
      status: gatewayReady
        ? "Complete"
        : status
          ? "Current"
          : "Setup not checked",
    },
    {
      label: "Secure tunnel",
      status: tunnelReady
        ? "Complete"
        : gatewayReady
          ? "Current"
          : "Not started",
    },
    {
      label: "ChatGPT tool calls",
      status: duplicateCalls
        ? "Duplicate calls detected"
        : lifecycleComplete
          ? "Complete"
          : tunnelReady
            ? `Current · ${completedCalls}/3 governed outcomes`
            : "Not started",
    },
    {
      label: "Verified proof",
      status: auditVerified
        ? "Complete"
        : lifecycleComplete
          ? "Current"
          : "Not started",
    },
  ];
  return (
    <ol className="quickstart-stepper" aria-label="ChatGPT Quickstart progress">
      {steps.map((step, index) => (
        <li
          aria-current={
            index === current && !auditVerified ? "step" : undefined
          }
          className={
            index < current || auditVerified
              ? "complete"
              : index === current
                ? "current"
                : "upcoming"
          }
          key={step.label}
        >
          <span aria-hidden="true">
            {index < current || auditVerified ? <Check size={14} /> : index + 1}
          </span>
          <div>
            <strong>{step.label}</strong>
            <small>{step.status}</small>
          </div>
        </li>
      ))}
    </ol>
  );
}

function QuickstartRuntimeStatus({
  error,
  loading,
  status,
}: {
  error: string | null;
  loading: boolean;
  status: QuickstartStatus | null;
}) {
  if (loading && !status) {
    return (
      <div className="quickstart-runtime-status" role="status">
        <RefreshCw size={18} aria-hidden="true" />
        Checking the local first-run companion…
      </div>
    );
  }
  if (error) {
    return (
      <div className="quickstart-runtime-status failed" role="alert">
        <ShieldAlert size={18} aria-hidden="true" />
        <span>
          <strong>Companion status unavailable.</strong> {error}
        </span>
      </div>
    );
  }
  if (!status) return null;
  const runtimeKeyDockerState =
    status.setupDetails?.runtimeKeyExcludedFromDocker === true
      ? "pass"
      : status.setupDetails?.runtimeKeyExcludedFromDocker === false
        ? "fail"
        : "pending";
  const checks = (
    <ul>
      {status.checks.map((check) => (
        <li className={check.state} key={check.id}>
          {check.state === "pass" ? (
            <Check size={15} aria-hidden="true" />
          ) : check.state === "fail" || check.state === "action_required" ? (
            <ShieldAlert size={15} aria-hidden="true" />
          ) : (
            <Circle size={15} aria-hidden="true" />
          )}
          <span>
            <strong>{quickstartCheckLabel(check.id)}</strong>
            {check.remediationCode && (
              <small>{humanizeCode(check.remediationCode)}</small>
            )}
          </span>
        </li>
      ))}
      {status.journey === "chatgpt" && (
        <li className={runtimeKeyDockerState}>
          {runtimeKeyDockerState === "pass" ? (
            <Check size={15} aria-hidden="true" />
          ) : runtimeKeyDockerState === "fail" ? (
            <ShieldAlert size={15} aria-hidden="true" />
          ) : (
            <Circle size={15} aria-hidden="true" />
          )}
          <span>
            <strong>OpenAI runtime key excluded from Docker</strong>
            <small>
              {runtimeKeyDockerState === "pass"
                ? "Verified"
                : runtimeKeyDockerState === "fail"
                  ? "Credential boundary failed"
                  : "Not checked yet"}
            </small>
          </span>
        </li>
      )}
    </ul>
  );
  return (
    <section
      className="quickstart-runtime-card"
      aria-labelledby="runtime-status-heading"
    >
      <div className="quickstart-runtime-heading">
        <div>
          <span className="command-kicker">Local readiness</span>
          <h3 id="runtime-status-heading">{quickstartStageLabel(status)}</h3>
        </div>
        <small>Session {status.sessionId}</small>
      </div>
      {status.journey === "local" &&
      status.setupStage === "gateway_ready" &&
      status.checks.length > 0 &&
      status.checks.every((check) => check.state === "pass") ? (
        <details className="quickstart-setup-details">
          <summary>All {status.checks.length} setup checks passed</summary>
          {checks}
        </details>
      ) : (
        checks
      )}
      {status.setupDetails && (
        <details className="quickstart-setup-details">
          <summary>Setup details</summary>
          <dl className="detail-grid">
            <div>
              <dt>Node</dt>
              <dd>{status.setupDetails.nodeVersion}</dd>
            </div>
            <div>
              <dt>Docker engine</dt>
              <dd>{status.setupDetails.dockerVersion}</dd>
            </div>
            <div>
              <dt>Docker Compose</dt>
              <dd>{status.setupDetails.composeVersion}</dd>
            </div>
            <div>
              <dt>Assigned port</dt>
              <dd>{status.setupDetails.port}</dd>
            </div>
            <div>
              <dt>Compose project</dt>
              <dd>
                <code>{status.setupDetails.projectName}</code>
              </dd>
            </div>
          </dl>
        </details>
      )}
      {status.tunnelUiUrl && (
        <a
          className="text-link"
          href={status.tunnelUiUrl}
          rel="noreferrer"
          target="_blank"
        >
          Open tunnel health UI <ExternalLink size={14} aria-hidden="true" />
        </a>
      )}
    </section>
  );
}

function PendingChatGptApproval({
  approvalId,
  approvalTimeoutMs,
  createdAt,
  returnTo,
}: {
  approvalId: string;
  approvalTimeoutMs: number;
  createdAt: string;
  returnTo: string;
}) {
  const [now, setNow] = useState(Date.now());
  useEffect(() => {
    const interval = window.setInterval(() => setNow(Date.now()), 30_000);
    return () => window.clearInterval(interval);
  }, []);
  const remaining = Math.max(
    0,
    Date.parse(createdAt) + approvalTimeoutMs - now,
  );
  return (
    <div className="chatgpt-approval-callout" role="status">
      <div>
        <ShieldAlert size={19} aria-hidden="true" />
        <span>
          <strong>ChatGPT is waiting for your decision.</strong>
          {remaining > 0
            ? ` About ${formatRemaining(remaining)} remains in this ChatGPT wait window.`
            : " The ChatGPT wait window may have ended; review the proposal, then retry the prompt if needed."}
          {" No mock email has been sent."}
        </span>
      </div>
      <a className="button-link" href={approvalHref(approvalId, returnTo)}>
        Review exact email
      </a>
    </div>
  );
}

function QuickstartAuditProof({
  chatGptProof,
  guided,
  onVerifiedChange,
  onStartNewProof,
  ready,
}: {
  chatGptProof?: {
    auditInvariantsValid: boolean;
    deletion?: ToolCallRecord;
    email?: ToolCallRecord;
    emailInputDecision: "edited" | "original" | "unknown";
    search?: ToolCallRecord;
  };
  onVerifiedChange?: (valid: boolean) => void;
  onStartNewProof?: () => void;
  guided?: boolean;
  ready: boolean;
}) {
  const [verification, setVerification] = useState<AuditVerification | null>(
    null,
  );
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const { copied, copy } = useClipboardCopy();
  const verificationId = useRef(0);
  const verify = useCallback(async () => {
    const request = ++verificationId.current;
    setLoading(true);
    setError(null);
    setVerification(null);
    try {
      const next = await fetchAuditVerification();
      if (request !== verificationId.current) return;
      setVerification(next);
      onVerifiedChange?.(next.valid);
    } catch (caught) {
      if (request !== verificationId.current) return;
      setError(caught instanceof Error ? caught.message : String(caught));
      onVerifiedChange?.(false);
    } finally {
      if (request === verificationId.current) setLoading(false);
    }
  }, [onVerifiedChange]);

  useEffect(() => {
    if (!ready) {
      setLoading(false);
      setVerification(null);
      setError(null);
      onVerifiedChange?.(false);
      return;
    }
    void verify();
    return () => {
      verificationId.current++;
    };
  }, [ready, verify, onVerifiedChange]);

  const verified = ready && verification?.valid === true;
  const resultHeading = useRef<HTMLHeadingElement>(null);
  useEffect(() => {
    if (guided && verified && document.activeElement === document.body) {
      resultHeading.current?.focus({ preventScroll: true });
      resultHeading.current?.scrollIntoView?.({ block: "center" });
    }
  }, [guided, verified]);
  const emailOutcome =
    chatGptProof?.email?.status === "rejected"
      ? "Email rejected by you; no execution occurred."
      : chatGptProof?.emailInputDecision === "edited"
        ? "Edited email approved and executed exactly once."
        : "Exact email approved and executed exactly once.";
  if (verified && chatGptProof?.auditInvariantsValid) {
    const sanitizedProof = [
      "ActionProxy Quickstart MCP proof (local)",
      "Allowed read executed exactly once.",
      emailOutcome,
      "Destructive deletion denied before dispatch.",
      `Local audit hash chain verified (${verification.partial ? "latest " : ""}${verification.checked} events checked).`,
      "Locally verified; not externally anchored.",
      "ActionProxy verified the local MCP path and policy outcomes. Confirm the upstream ChatGPT result in the conversation.",
    ].join("\n");
    return (
      <section
        className="quickstart-proof-card chatgpt-verified-proof ready"
        aria-labelledby="quickstart-proof-heading"
      >
        <div>
          <span className="command-kicker">Verified proof</span>
          <h3 id="quickstart-proof-heading">
            You governed three Quickstart MCP tool calls from your Mac
          </h3>
          <ul className="verified-outcome-list">
            <li>
              <Check size={16} aria-hidden="true" /> Allowed read executed
              exactly once.
            </li>
            <li>
              <Check size={16} aria-hidden="true" /> {emailOutcome}
            </li>
            <li>
              <Check size={16} aria-hidden="true" /> Deletion denied before
              dispatch; zero execution attempts.
            </li>
            <li>
              <Check size={16} aria-hidden="true" /> Local append-only hash
              chain verified.
            </li>
          </ul>
          <p>
            Locally verified; not externally anchored. ActionProxy verified the
            local MCP path and policy outcomes. Confirm the upstream ChatGPT
            result in the conversation.
          </p>
          <div className="quickstart-proof-actions">
            <a className="text-link" href="#/audit">
              Inspect this audit trail
            </a>
            <button
              className="secondary"
              onClick={() => void copy("proof", sanitizedProof)}
              type="button"
            >
              {copied === "proof" ? "Proof copied" : "Copy sanitized proof"}
            </button>
            {onStartNewProof ? (
              <button
                className="button-link"
                onClick={onStartNewProof}
                type="button"
              >
                Start a new proof
              </button>
            ) : (
              <a className="button-link" href="#/demo?journey=chatgpt">
                Start a new proof
              </a>
            )}
          </div>
          {copied === null && (
            <div role="alert">
              Clipboard unavailable. Copy this proof manually.
              <pre>{sanitizedProof}</pre>
            </div>
          )}
          <div className="quickstart-stop-command">
            <span>When finished, stop the local companion:</span>
            <code>./actionproxy stop</code>
          </div>
        </div>
      </section>
    );
  }
  return (
    <section
      className={`quickstart-proof-card ${verified ? "ready" : "waiting"}`}
      aria-labelledby="quickstart-proof-heading"
    >
      <div>
        <span className="command-kicker">Final proof</span>
        <h3 id="quickstart-proof-heading" ref={resultHeading} tabIndex={-1}>
          {verified
            ? verification.partial
              ? "Quickstart complete: recent audit events verified"
              : "Quickstart complete: audit chain verified"
            : verification && !verification.valid
              ? "Tool outcomes observed, but audit verification failed"
              : ready
                ? "Checking the audit chain"
                : chatGptProof
                  ? "Waiting for this session’s audit events"
                  : "Audit proof unlocks after the lifecycle"}
        </h3>
        <p>
          {verification?.valid
            ? verification.partial
              ? `The latest ${verification.checked} events verified. Older events were outside this check.`
              : `${verification.checked} append-only events form a valid local hash chain.`
            : verification && !verification.valid
              ? `${verification.errors?.length ?? "Unknown"} audit-chain errors were found.`
              : "Complete all three steps to check the events in the audit log."}
        </p>
        {error && <small className="field-error">{error}</small>}
      </div>
      <div className="quickstart-proof-actions">
        <button
          className="secondary"
          disabled={!ready || loading}
          onClick={() => void verify()}
          type="button"
        >
          {loading
            ? "Verifying…"
            : verified
              ? "Verify again"
              : verification
                ? "Retry verification"
                : "Verify audit chain"}
        </button>
        {verified && !chatGptProof && (
          <a className="button-link" href="#/connect">
            Write a file with approval
          </a>
        )}
        <a className="text-link" href="#/audit">
          Inspect evidence
        </a>
      </div>
    </section>
  );
}

function useQuickstartStatus(sessionId?: string) {
  const [status, setStatus] = useState<QuickstartStatus | null>(null);
  const [loading, setLoading] = useState(Boolean(sessionId));
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    if (!sessionId) {
      setStatus(null);
      setLoading(false);
      setError(null);
      return;
    }
    let cancelled = false;
    const poll = async () => {
      try {
        const next = await fetchQuickstartStatus(sessionId);
        if (!cancelled) {
          setStatus(next);
          setError(null);
        }
      } catch (caught) {
        if (!cancelled) {
          setError(caught instanceof Error ? caught.message : String(caught));
        }
      } finally {
        if (!cancelled) setLoading(false);
      }
    };
    void poll();
    const interval = window.setInterval(() => void poll(), 2_000);
    const refreshOnFocus = () => void poll();
    window.addEventListener("focus", refreshOnFocus);
    return () => {
      cancelled = true;
      window.clearInterval(interval);
      window.removeEventListener("focus", refreshOnFocus);
    };
  }, [sessionId]);
  return { error, loading, status };
}

function ToolCallDetail({ data, id }: { data: DashboardData; id: string }) {
  const listed = data.toolCalls.find((call) => call.id === id);
  const [loaded, setLoaded] = useState<ToolCallRecord | null>(null);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    if (listed) return;
    let cancelled = false;
    fetchToolCall(id)
      .then((call) => {
        if (!cancelled) setLoaded(call);
      })
      .catch((caught) => {
        if (!cancelled)
          setError(caught instanceof Error ? caught.message : String(caught));
      });
    return () => {
      cancelled = true;
    };
  }, [id, listed]);
  const call = listed ?? loaded;
  if (error) return <ErrorState message={error} />;
  if (!call) return <p role="status">Loading tool call…</p>;
  return (
    <section className="panel page-panel" aria-labelledby="tool-call-heading">
      <PanelHeading
        icon={<FileSearch size={18} />}
        id="tool-call-heading"
        title="Tool-call record"
      />
      <div className="record-title">
        <code>{call.toolName}</code>
        <Status
          label={call.status}
          tone={
            call.status === "executed"
              ? "good"
              : call.status === "blocked" ||
                  call.status === "failed" ||
                  call.status === "rejected"
                ? "bad"
                : "pending"
          }
        />
      </div>
      <dl className="detail-grid">
        <div>
          <dt>Requested by</dt>
          <dd>{call.requestedBy}</dd>
        </div>
        <div>
          <dt>Agent</dt>
          <dd>{call.agentId}</dd>
        </div>
        <div>
          <dt>Decision</dt>
          <dd>{call.decision ?? "pending"}</dd>
        </div>
        <div>
          <dt>Updated</dt>
          <dd>{formatDate(call.updatedAt)}</dd>
        </div>
      </dl>
      <h2>Exact input</h2>
      <pre>{prettyJson(call.input)}</pre>
      {call.contentInfluence && (
        <ContentInfluence evidence={call.contentInfluence} />
      )}
    </section>
  );
}

function NotFound({ requestedPath }: { requestedPath: string }) {
  return (
    <section className="panel page-panel not-found-panel">
      <PanelHeading
        icon={<FileSearch size={18} />}
        id="not-found-heading"
        title="Page not found"
      />
      <p>
        The Community console has no <code>{requestedPath}</code> view.
      </p>
      <a className="text-link" href="#/">
        Return to overview
      </a>
    </section>
  );
}
function ErrorState({ message }: { message: string }) {
  return (
    <section className="panel page-panel">
      <PanelHeading
        icon={<TriangleAlert size={18} />}
        id="error-heading"
        title="Could not load this record"
      />
      <p className="field-error" role="alert">
        {message}
      </p>
      <a className="text-link" href="#/">
        Return to overview
      </a>
    </section>
  );
}
function Empty({ body, title }: { body: string; title: string }) {
  return (
    <div className="empty-state">
      <strong>{title}</strong>
      <p>{body}</p>
    </div>
  );
}
function PanelHeading({
  icon,
  id,
  title,
}: {
  icon: ReactNode;
  id: string;
  title: string;
}) {
  return (
    <div className="panel-header">
      <h2 id={id}>
        <span aria-hidden="true">{icon}</span>
        {title}
      </h2>
    </div>
  );
}
function Status({
  label,
  tone,
}: {
  label: string;
  tone: "bad" | "good" | "neutral" | "pending";
}) {
  return <span className={`status-badge ${tone}`}>{label}</span>;
}

function ToolCallTable({ calls }: { calls: ToolCallRecord[] }) {
  if (!calls.length)
    return (
      <Empty
        title="No tool calls yet"
        body="Run the local lifecycle to create the first governed records."
      />
    );
  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Tool</th>
            <th>Status</th>
            <th>Decision</th>
            <th>Requested by</th>
            <th>Updated</th>
          </tr>
        </thead>
        <tbody>
          {calls.map((call) => (
            <tr key={call.id}>
              <td>
                <a href={`#/tool-calls/${encodeURIComponent(call.id)}`}>
                  {call.toolName}
                </a>
              </td>
              <td>{call.status}</td>
              <td>{decisionLabel(call.decision)}</td>
              <td>{call.requestedBy}</td>
              <td>{formatDate(call.updatedAt)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function decisionLabel(decision?: PolicyDecision) {
  return decision === "allow"
    ? "Allowed"
    : decision === "deny"
      ? "Denied"
      : decision === "require_approval"
        ? "Needs approval"
        : "Pending";
}
function mcpProfiles(data: DashboardData): McpWrapperProfileSummary[] {
  return (
    data.integrations?.downstreamToolSources?.mcpWrapper.profiles ??
    data.integrations?.mcpWrapper.profiles ??
    []
  );
}
function isTunnelCall(call: ToolCallRecord) {
  return trustedQuickstartContext(call)?.journey === "chatgpt";
}
function trustedQuickstartContext(
  call: ToolCallRecord,
): { journey: QuickstartJourney; sessionId: string } | undefined {
  const sessionId = call.metadata?.actionproxyQuickstartSessionId;
  if (
    call.metadata?.actionproxyQuickstartOrigin !== "secure_mcp_tunnel" ||
    typeof sessionId !== "string" ||
    !quickstartSessionIdPattern.test(sessionId)
  ) {
    return undefined;
  }
  return { journey: "chatgpt", sessionId };
}
function isQuickstartCall(call: ToolCallRecord): boolean {
  return (
    isTunnelCall(call) ||
    (call.metadata?.demo === "customer-support-agent" &&
      call.actionEnvelope?.executionMode !== "external_grant")
  );
}
function localDemoQuickstartContext(
  call: ToolCallRecord,
): { guided: boolean; sessionId: string } | undefined {
  const sessionId = call.metadata?.demoQuickstartSessionId;
  if (
    call.metadata?.demo !== "customer-support-agent" ||
    typeof sessionId !== "string" ||
    !quickstartSessionIdPattern.test(sessionId)
  ) {
    return undefined;
  }
  // This ordinary HTTP metadata is navigation guidance only. Unlike tunnel
  // provenance, it grants no trust, identity, policy, or execution authority.
  return {
    guided: call.metadata?.demoQuickstartGuided === true,
    sessionId,
  };
}
function latestToolCall(calls: ToolCallRecord[], toolName: string) {
  return calls
    .filter((call) => call.toolName === toolName)
    .sort((left, right) => right.createdAt.localeCompare(left.createdAt))[0];
}
function hasTunnelActivity(data: DashboardData) {
  return data.toolCalls.some(isTunnelCall);
}
function findWaitingApproval(data: DashboardData, route: CommunityRoute) {
  const demo =
    route.name === "demo"
      ? route
      : route.name === "approvalDetail"
        ? route.returnTarget
        : undefined;
  const candidates = data.pendingApprovals.flatMap((approval) => {
    const toolCall = data.toolCalls.find(
      (call) => call.id === approval.toolCallId,
    );
    if (demo && toolCall) {
      if (!isQuickstartCall(toolCall)) return [];
      const tunnel = trustedQuickstartContext(toolCall);
      if ((demo.journey ?? "local") !== (tunnel?.journey ?? "local")) return [];
      const session =
        tunnel?.sessionId ?? toolCall.metadata.demoQuickstartSessionId;
      if (demo.sessionId !== session) return [];
    }
    return toolCall
      ? [
          {
            approval,
            returnTo: quickstartReturnForCall(toolCall, route),
            toolCall,
          },
        ]
      : [];
  });
  return (
    candidates.find(
      ({ toolCall }) =>
        toolCall.toolName === "gmail.send_email" && isQuickstartCall(toolCall),
    ) ?? candidates[0]
  );
}
function quickstartReturnForCall(
  call: ToolCallRecord,
  route: CommunityRoute,
): string | undefined {
  const trustedContext = trustedQuickstartContext(call);
  if (trustedContext) {
    return `#/demo?journey=${trustedContext.journey}&session=${encodeURIComponent(trustedContext.sessionId)}`;
  }
  if (isQuickstartCall(call)) {
    const localContext = localDemoQuickstartContext(call);
    const routeSession =
      route.name === "demo" && route.journey !== "chatgpt"
        ? route.sessionId
        : undefined;
    const sessionId = localContext?.sessionId ?? routeSession;
    const base = sessionId
      ? `#/demo?journey=local&session=${encodeURIComponent(sessionId)}`
      : "#/demo?journey=local";
    const guided =
      localContext?.guided || (route.name === "demo" && route.guided);
    return guided ? `${base}&guided=1` : base;
  }
  return undefined;
}
function approvalHref(id: string, returnTo?: string): string {
  const base = `#/approvals/${encodeURIComponent(id)}`;
  return returnTo ? `${base}?returnTo=${encodeURIComponent(returnTo)}` : base;
}
function quickstartHref(call: ToolCallRecord): string {
  const trustedContext = trustedQuickstartContext(call);
  const localContext = localDemoQuickstartContext(call);
  return trustedContext
    ? `#/demo?journey=${trustedContext.journey}&session=${encodeURIComponent(trustedContext.sessionId)}`
    : localContext
      ? `#/demo?journey=local&session=${encodeURIComponent(localContext.sessionId)}${localContext.guided ? "&guided=1" : ""}`
      : call.metadata?.demo === "customer-support-agent"
        ? "#/demo?journey=local"
        : "#/approvals";
}
function parseQuickstartReturnTarget(
  value: string | null,
): QuickstartReturnTarget | undefined {
  if (value === "#/demo") return {};
  if (!value?.startsWith("#/demo?")) return undefined;

  const rawQuery = value.slice("#/demo?".length);
  if (!rawQuery || rawQuery.includes("#")) return undefined;
  const query = new URLSearchParams(rawQuery);
  const allowedNames = new Set(["guided", "journey", "session"]);
  const names = [...query.keys()];
  if (
    names.some(
      (name) => !allowedNames.has(name) || query.getAll(name).length !== 1,
    )
  ) {
    return undefined;
  }

  const requestedJourney = query.get("journey");
  const journey: QuickstartJourney | undefined =
    requestedJourney === "local"
      ? "local"
      : requestedJourney === "chatgpt"
        ? "chatgpt"
        : undefined;
  if (!journey) return undefined;

  const sessionId = query.get("session")?.trim();
  if (sessionId && !quickstartSessionIdPattern.test(sessionId))
    return undefined;

  const guided = query.get("guided");
  if (guided !== null && (guided !== "1" || journey !== "local")) {
    return undefined;
  }

  return {
    ...(guided === "1" ? { guided: true as const } : {}),
    journey,
    ...(sessionId ? { sessionId } : {}),
  };
}
function quickstartReturnHref(target: QuickstartReturnTarget): string {
  const journey =
    target.journey === "local"
      ? "local"
      : target.journey === "chatgpt"
        ? "chatgpt"
        : undefined;
  if (!journey) return "#/demo";
  const query = [`journey=${journey}`];
  if (target.sessionId) {
    query.push(`session=${encodeURIComponent(target.sessionId)}`);
  }
  if (target.guided) query.push("guided=1");
  return `#/demo?${query.join("&")}`;
}
function readChatGptProofStart(sessionId?: string): string | null {
  if (!sessionId || typeof window === "undefined") return null;
  const value = window.localStorage.getItem(
    `${chatGptProofStartStoragePrefix}${sessionId}`,
  );
  return value && Number.isFinite(Date.parse(value)) ? value : null;
}
function promptStateLabel(
  state: "active" | "complete" | "locked" | "waiting",
  call?: ToolCallRecord,
  index?: number,
  attemptedIndex?: number,
): string {
  if (state === "complete")
    return call?.status === "blocked"
      ? "Denied before downstream execution"
      : call?.status === "rejected"
        ? "Rejected by you; no execution occurred."
        : "Observed in this quickstart session";
  if (state === "waiting")
    return call?.status === "pending_approval"
      ? "Waiting for your ActionProxy approval"
      : "Call received; waiting for its terminal outcome";
  if (state === "active")
    return index === attemptedIndex
      ? `Listening for ${index === undefined ? "the ActionProxy tool" : (tunnelTools[index]?.[0] ?? "the ActionProxy tool")}`
      : "Copy this prompt into a new ChatGPT chat";
  return "Complete the previous proof step first";
}
function quickstartStageLabel(status: QuickstartStatus): string {
  const stage = status.setupStage;
  if (stage === "tunnel_checking") {
    const doctor = status.checks.find((check) => check.id === "tunnel_doctor");
    return doctor?.state === "pass"
      ? "Starting Secure MCP Tunnel"
      : "Checking tunnel access";
  }
  const labels: Record<QuickstartStatus["setupStage"], string> = {
    failed: "Setup needs attention",
    gateway_ready: "Local gateway ready",
    gateway_starting: "Starting local gateway",
    tunnel_checking: "Checking tunnel access",
    tunnel_ready: "Tunnel connection ready",
    tunnel_stopped: "Connection lost",
  };
  return labels[stage];
}
function quickstartCheckLabel(id: string): string {
  const labels: Record<string, string> = {
    compose: "Docker Compose",
    docker_cli: "Docker CLI",
    docker_daemon: "Docker Desktop",
    gateway: "ActionProxy gateway",
    loopback: "Loopback-only binding",
    node: "Node.js",
    storage: "Demo storage",
    tool_discovery: "Three governed MCP tools",
    tunnel_client: "OpenAI tunnel client",
    tunnel_doctor: "Tunnel permissions and profile",
    tunnel_readiness: "Tunnel connection",
  };
  return labels[id] ?? humanizeCode(id);
}
function humanizeCode(value: string): string {
  const words = value.replaceAll(/[_-]+/gu, " ").trim();
  return words ? words[0]!.toUpperCase() + words.slice(1) : value;
}
function formatRemaining(milliseconds: number): string {
  const seconds = Math.ceil(milliseconds / 1_000);
  const minutes = Math.floor(seconds / 60);
  const remainder = seconds % 60;
  return minutes
    ? `${minutes}:${String(remainder).padStart(2, "0")}`
    : `${remainder} seconds`;
}
function lifecycleState(data: DashboardData) {
  const calls = data.toolCalls.filter(
    (call) => call.metadata?.demo === "customer-support-agent",
  );
  const email = latestToolCall(calls, "gmail.send_email");
  const sessionId = email && localDemoQuickstartContext(email)?.sessionId;
  const sessionCalls = calls.filter(
    (call) => call.metadata.demoQuickstartSessionId === sessionId,
  );
  const search = latestToolCall(sessionCalls, "docs.search");
  const deletion = latestToolCall(sessionCalls, "dangerous.delete_customer");
  const approval = email
    ? data.pendingApprovals.find(
        (candidate) => candidate.toolCallId === email.id,
      )
    : undefined;
  return {
    approval,
    complete: hasLocalProof(data, search, email, deletion, sessionId),
  };
}
function groupAudit(events: AuditEvent[], query: string, selectedId?: string) {
  const needle = query.toLowerCase();
  const filtered = selectedId
    ? events.filter((event) => event.toolCallId === selectedId)
    : needle
      ? events.filter((event) =>
          JSON.stringify(event).toLowerCase().includes(needle),
        )
      : events;
  const groups = new Map<string, AuditEvent[]>();
  for (const event of filtered) {
    const id = event.toolCallId ?? event.approvalId ?? "gateway";
    const group = groups.get(id);
    if (group) group.push(event);
    else groups.set(id, [event]);
  }
  return [...groups.entries()]
    .map(([id, groupEvents]) => ({
      id,
      events: groupEvents.sort((a, b) =>
        a.timestamp.localeCompare(b.timestamp),
      ),
    }))
    .sort((a, b) =>
      (b.events.at(-1)?.timestamp ?? "").localeCompare(
        a.events.at(-1)?.timestamp ?? "",
      ),
    );
}
function countAuditEvents(
  events: AuditEvent[],
  toolCallId: string,
  type: string,
): number {
  return events.filter(
    (event) => event.toolCallId === toolCallId && event.type === type,
  ).length;
}
function toggleSet(current: Set<string>, value: string) {
  const next = new Set(current);
  if (next.has(value)) next.delete(value);
  else next.add(value);
  return next;
}
function prettyJson(value: unknown) {
  return JSON.stringify(redact(value ?? null), null, 2);
}
async function hashJsonForDisplay(
  value: JsonObject,
): Promise<string | undefined> {
  if (!globalThis.crypto?.subtle) return undefined;
  const digest = await globalThis.crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(stableJsonForHash(value)),
  );
  return [...new Uint8Array(digest)]
    .map((byte) => byte.toString(16).padStart(2, "0"))
    .join("");
}
function stableJsonForHash(value: unknown): string {
  if (value === null || typeof value !== "object")
    return JSON.stringify(value) ?? "null";
  if (Array.isArray(value))
    return `[${value.map((item) => stableJsonForHash(item)).join(",")}]`;
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, item]) => item !== undefined)
    .sort(([left], [right]) => left.localeCompare(right));
  return `{${entries
    .map(([key, item]) => `${JSON.stringify(key)}:${stableJsonForHash(item)}`)
    .join(",")}}`;
}
function redact(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(redact);
  if (!value || typeof value !== "object") return value;
  return Object.fromEntries(
    Object.entries(value as Record<string, unknown>).map(([key, entry]) => [
      key,
      /(?:authorization|cookie|password|secret|token)$/iu.test(
        key.replaceAll(/[-_\s]/g, ""),
      )
        ? "[REDACTED]"
        : redact(entry),
    ]),
  );
}
function formatDate(value: string, seconds = false) {
  const date = new Date(value);
  return Number.isNaN(date.valueOf())
    ? value
    : new Intl.DateTimeFormat(undefined, {
        dateStyle: "medium",
        timeStyle: seconds ? "medium" : "short",
      }).format(date);
}

function useCommunityRoute(): CommunityRoute {
  const [route, setRoute] = useState(() => parseRoute(window.location.hash));
  useEffect(() => {
    const update = () => setRoute(parseRoute(window.location.hash));
    window.addEventListener("hashchange", update);
    update();
    return () => window.removeEventListener("hashchange", update);
  }, []);
  return route;
}

function parseRoute(hash: string): CommunityRoute {
  const normalized = hash.replace(/^#\/?/u, "");
  const [rawPath = "", rawQuery = ""] = normalized.split("?", 2);
  const path = rawPath.replace(/\/$/u, "");
  const query = new URLSearchParams(rawQuery);
  let parts: string[];
  try {
    parts = path ? path.split("/").map(decodeURIComponent) : [];
  } catch {
    // A truncated percent escape in a copied link must not break the console.
    return { name: "notFound", requestedPath: `#/${path}` };
  }
  if (!parts.length) return { name: "overview" };
  if (parts[0] === "approvals" && parts[1] && parts.length === 2) {
    return {
      id: parts[1],
      name: "approvalDetail",
      returnTarget: parseQuickstartReturnTarget(query.get("returnTo")),
    };
  }
  if (parts[0] === "approvals" && parts.length === 1)
    return { name: "approvals" };
  if (parts[0] === "authorized" && parts.length === 1)
    return { name: "authorized" };
  if (parts[0] === "audit" && parts.length === 1) return { name: "audit" };
  if (parts[0] === "policy" && parts.length === 1) return { name: "policy" };
  if (parts[0] === "integrations" && parts.length === 1)
    return { name: "integrations" };
  if (parts[0] === "connect" && parts.length === 1) return { name: "connect" };
  if (parts[0] === "demo" && parts.length === 1) {
    const journey = query.get("journey");
    const sessionId = query.get("session")?.trim();
    return {
      guided: query.get("guided") === "1" ? true : undefined,
      journey:
        journey === "local" || journey === "chatgpt" ? journey : undefined,
      name: "demo",
      sessionId:
        sessionId && quickstartSessionIdPattern.test(sessionId)
          ? sessionId
          : undefined,
    };
  }
  if (parts[0] === "tool-calls" && parts[1] && parts.length === 2)
    return { id: parts[1], name: "toolCallDetail" };
  return { name: "notFound", requestedPath: `#/${path}` };
}

function routeTitle(route: CommunityRoute) {
  if (route.name === "approvalDetail")
    return "Review one exact proposed action";
  if (route.name === "approvals") return "Pending human decisions";
  if (route.name === "authorized") return "External execution grants";
  if (route.name === "audit") return "Append-only lifecycle evidence";
  if (route.name === "policy") return "Local YAML policy";
  if (route.name === "integrations")
    return "Approval channels, MCP profiles, and local mocks";
  if (route.name === "demo") return "Guided local and ChatGPT quickstart";
  if (route.name === "connect") return "Your first governed tool";
  if (route.name === "toolCallDetail") return "Tool-call evidence";
  if (route.name === "notFound") return "Unknown Community route";
  return "Local and self-hosted evaluation";
}
