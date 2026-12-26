import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createServer } from "node:net";
import {
  mkdtemp,
  readFile,
  writeFile,
  access,
  readdir,
} from "node:fs/promises";
import path from "node:path";
import os from "node:os";
import { fileURLToPath } from "node:url";
import { createApprovedFile } from "./approved-file.mjs";
const root = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "../../..",
);
const scratch = await mkdtemp(
  path.join(os.tmpdir(), "actionproxy-approved-file-http-"),
);
const port = await new Promise((resolve, reject) => {
  const s = createServer();
  s.on("error", reject);
  s.listen(0, "127.0.0.1", () => {
    const p = s.address().port;
    s.close(() => resolve(p));
  });
});
const gateway = `http://127.0.0.1:${port}`;
const child = spawn(
  process.execPath,
  [path.join(root, "apps/server/dist/index.js")],
  {
    cwd: scratch,
    env: {
      PATH: process.env.PATH,
      TMPDIR: scratch,
      ACTIONPROXY_DISABLE_LOCAL_ENV_FILES: "true",
      ACTIONPROXY_HOST: "127.0.0.1",
      ACTIONPROXY_PORT: String(port),
      ACTIONPROXY_STORAGE: "memory",
      ACTIONPROXY_AUTH_MODE: "none",
      ACTIONPROXY_DEPLOYMENT_MODE: "local",
      ACTIONPROXY_POLICY_PATH: path.join(
        root,
        "apps/server/src/policies/default.policy.yaml",
      ),
      ACTIONPROXY_LOCAL_EXECUTION: "mock",
      ACTIONPROXY_DATA_DIR: path.join(scratch, "data"),
      ACTIONPROXY_WEB_DIST_PATH: path.join(scratch, "no-web"),
      ACTIONPROXY_LOG_LEVEL: "error",
      ACTIONPROXY_MCP_STREAMABLE_HTTP_ENABLED: "false",
      ACTIONPROXY_MCP_STDIO_DISCOVERY_ENABLED: "false",
      ACTIONPROXY_OTEL_ENABLED: "false",
    },
    stdio: ["ignore", "pipe", "pipe"],
  },
);
let logs = "";
child.stdout.on("data", (d) => {
  logs += d;
});
child.stderr.on("data", (d) => {
  logs += d;
});
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
async function req(route, body) {
  const res = await fetch(gateway + route, {
    ...(body
      ? {
          method: "POST",
          body: JSON.stringify(body),
          headers: { "Content-Type": "application/json" },
        }
      : {}),
  });
  const text = await res.text();
  if (!res.ok) throw new Error(`${route}: ${res.status} ${text}`);
  return JSON.parse(text);
}
async function absent(p) {
  await assert.rejects(access(p), { code: "ENOENT" });
}
async function attempts(id) {
  return (await req(`/v1/tool-calls/${id}/execution-attempts`)).attempts;
}
async function audit(id) {
  return (await req(`/v1/audit?toolCallId=${id}&limit=100`)).events;
}
const evidence = {
  scratch,
  gateway,
  node: process.version,
  sdk: JSON.parse(
    await readFile(
      new URL(
        "./node_modules/@actionproxy/sdk-js/package.json",
        import.meta.url,
      ),
    ),
  ).version,
  cases: [],
};
try {
  let ready = false;
  for (let i = 0; i < 100; i++) {
    try {
      await req("/health");
      ready = true;
      break;
    } catch {}
    if (child.exitCode !== null) throw new Error(`Server exited: ${logs}`);
    await sleep(50);
  }
  assert(ready, `Server not ready: ${logs}`);
  async function runCase(name, decision, expected) {
    let signal;
    const submitted = new Promise((resolve) => (signal = resolve));
    const outputDirectory = path.join(scratch, name);
    const task = createApprovedFile({
      gateway,
      outputDirectory,
      wait: { timeoutMs: 10000, intervalMs: 50 },
      onState: (s) => {
        if (s.stage === "submitted") signal(s);
      },
    });
    const outcome = task.then(
      (value) => ({ value }),
      (error) => ({ error }),
    );
    const initial = await submitted;
    await absent(initial.outputPath);
    assert.equal((await attempts(initial.toolCallId)).length, 0);
    const pending = await req("/v1/approvals/pending");
    const approval = pending.approvals.find(
      (a) => a.toolCallId === initial.toolCallId,
    );
    assert(approval);
    const review = await req(`/v1/approvals/${approval.id}/review`);
    assert.equal(review.toolCall.status, "pending_approval");
    assert.equal(review.actionEnvelope.executionMode, "external_grant");
    const input = review.toolCall.input;
    let decisionResponse;
    if (decision === "reject")
      decisionResponse = await req(`/v1/approvals/${approval.id}/reject`, {
        rejectedBy: "local-developer",
        reason: "Smoke rejection",
      });
    else
      decisionResponse = await req(`/v1/approvals/${approval.id}/approve`, {
        approvedBy: "local-developer",
        reviewHash: review.reviewHash,
        inputDecision:
          decision === "original"
            ? { mode: "original" }
            : { mode: "edited", input: decision(input) },
      });
    const settled = await outcome;
    if (expected.error) {
      assert(settled.error);
      assert.match(settled.error.message, expected.error);
      await absent(initial.outputPath);
      const held = await attempts(initial.toolCallId);
      assert.equal(held.length, 1);
      assert.equal(held[0].state, "reserved");
      assert.equal(held[0].dispatchedAt, undefined);
    } else {
      if (settled.error) throw settled.error;
      assert.equal(settled.value.status, expected.status);
      assert.equal(settled.value.created, expected.created);
      if (expected.created) {
        assert.equal(
          await readFile(initial.outputPath, "utf8"),
          expected.content ?? input.content,
        );
        const stat = await import("node:fs/promises").then((m) =>
          m.stat(initial.outputPath),
        );
        assert.equal(stat.mode & 0o777, 0o600);
      } else await absent(initial.outputPath);
      assert.equal(
        (await attempts(initial.toolCallId)).length,
        expected.created ? 1 : 0,
      );
    }
    const final = await req(`/v1/tool-calls/${initial.toolCallId}`);
    const executions = await attempts(initial.toolCallId);
    const events = await audit(initial.toolCallId);
    if (expected.created) {
      assert.equal(final.status, "executed");
      assert.equal(executions[0].state, "succeeded");
      assert.equal(executions[0].executionMode, "external_grant");
    }
    evidence.cases.push({
      name,
      initial,
      final,
      executions,
      events,
      result: settled.value,
      error: settled.error?.message,
      decisionStatus: decisionResponse.toolCall.status,
    });
    console.log(
      `PASS ${name}: ${expected.created ? "exact file, one succeeded external attempt" : expected.error ? "zero files, one undispatched reservation" : "zero files, zero attempts"}; final=${final.status}`,
    );
  }
  await runCase("original", "original", { status: "executed", created: true });
  await runCase("rejected", "reject", { status: "rejected", created: false });
  const changed = "# Reviewed note\n\nEdited at approval — exact bytes.\n";
  await runCase("edited-content", (input) => ({ ...input, content: changed }), {
    status: "executed",
    created: true,
    content: changed,
  });
  await runCase(
    "edited-filename",
    (input) => ({ ...input, fileName: "../redirect.md" }),
    { error: /not a bounded note/ },
  );
  await absent(path.join(scratch, "redirect.md"));
  evidence.auditVerification = await req("/v1/audit/verify");
  assert.equal(evidence.auditVerification.valid, true);
  await writeFile(
    path.join(scratch, "evidence.json"),
    JSON.stringify(evidence, null, 2),
  );
  console.log(
    `PASS audit verification: ${JSON.stringify(evidence.auditVerification)}`,
  );
  console.log(`Evidence: ${scratch}/evidence.json`);
} finally {
  child.kill("SIGTERM");
  await new Promise((resolve) => {
    if (child.exitCode !== null) return resolve();
    child.once("exit", resolve);
    setTimeout(resolve, 3000).unref();
  });
  await writeFile(path.join(scratch, "server.log"), logs);
}
