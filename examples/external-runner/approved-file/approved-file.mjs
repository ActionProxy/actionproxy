#!/usr/bin/env node
import { randomUUID } from "node:crypto";
import { mkdir, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { ActionProxyClient } from "@actionproxy/sdk-js";

export async function createApprovedFile({
  gateway,
  outputDirectory = path.join(os.tmpdir(), "actionproxy-approved-files"),
  onState = () => {},
  wait = {},
}) {
  const url = new URL(gateway);
  if (
    url.protocol !== "http:" ||
    !["127.0.0.1", "localhost", "[::1]"].includes(url.hostname) ||
    url.username ||
    url.password ||
    url.search ||
    url.hash ||
    !["", "/"].includes(url.pathname)
  ) {
    throw new Error(
      "Use the local HTTP gateway origin from ActionProxy, for example http://127.0.0.1:8787.",
    );
  }
  const client = new ActionProxyClient({ baseUrl: url.origin });
  const operationId = randomUUID();
  const fileName = `approved-note-${operationId}.md`;
  const outputPath = path.join(path.resolve(outputDirectory), fileName);
  const reviewUrl = `${url.origin}/app#/approvals`;
  const submitted = await client.submitToolCall(
    {
      agentId: "first-real-tool",
      requestedBy: "local-developer",
      toolName: "local.write_note",
      reason: "Create a local note only after a person reviews its contents.",
      action: {
        executionMode: "external_grant",
        protocol: "custom",
        source: { name: "approved-file-example", type: "custom" },
        operation: { kind: "write", name: "write_note" },
      },
      input: {
        fileName,
        content:
          "# Approved note\n\nThis real file was created after human review in ActionProxy.\n",
      },
    },
    { idempotencyKey: `first-real-tool:${operationId}` },
  );
  onState({
    stage: "submitted",
    toolCallId: submitted.id,
    outputPath,
    reviewUrl,
    status: submitted.status,
  });

  const approved = await client.waitForToolCall(submitted.id, {
    until: ["authorized", "executed", "blocked", "rejected", "failed"],
    timeoutMs: 15 * 60 * 1000,
    intervalMs: 1000,
    ...wait,
  });
  if (approved.status !== "authorized") {
    onState({
      stage: "stopped",
      toolCallId: approved.id,
      status: approved.status,
      outputPath,
    });
    return {
      status: approved.status,
      toolCallId: approved.id,
      outputPath,
      created: false,
    };
  }

  // A reviewer may edit the content, but cannot redirect this example's write.
  const input = approved.input;
  if (
    input.fileName !== fileName ||
    typeof input.content !== "string" ||
    Buffer.byteLength(input.content, "utf8") > 16000 ||
    Object.keys(input).some((key) => !["fileName", "content"].includes(key))
  ) {
    throw new Error(
      `The reviewed input is not a bounded note for ${fileName}. No file was written.`,
    );
  }
  const grant = approved.result?.grant;
  if (!grant || typeof grant.id !== "string")
    throw new Error(
      "Authorization has no execution grant. No file was written.",
    );
  await client.consumeExecutionGrant(grant.id, {
    input: approved.input,
    policyVersionHash: approved.policyVersionHash,
    toolCallId: approved.id,
    toolName: approved.toolName,
  });

  try {
    await mkdir(path.dirname(outputPath), { recursive: true, mode: 0o700 });
    await writeFile(outputPath, input.content, {
      encoding: "utf8",
      flag: "wx",
      mode: 0o600,
    });
  } catch (error) {
    await client
      .reportExecutionGrantOutcome(grant.id, {
        status: "unknown_outcome",
        error:
          "The local file write did not finish with a confirmed result. Inspect the output before taking further action.",
      })
      .catch(() => {});
    throw new Error(
      `Inspect ${outputPath} before retrying; this example never automatically repeats a write.`,
      { cause: error },
    );
  }
  try {
    await client.reportExecutionGrantOutcome(grant.id, {
      status: "succeeded",
      result: {
        created: true,
        fileName,
        bytes: Buffer.byteLength(input.content, "utf8"),
      },
    });
  } catch (error) {
    throw new Error(
      `The file exists at ${outputPath}, but its outcome could not be recorded. Do not rerun the write; inspect action ${approved.id}.`,
      { cause: error },
    );
  }
  const result = {
    status: "executed",
    toolCallId: approved.id,
    outputPath,
    created: true,
  };
  onState({ stage: "completed", ...result });
  return result;
}

if (
  process.argv[1] &&
  path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)
) {
  const args = process.argv.slice(2);
  if (args.length !== 2 || args[0] !== "--gateway") {
    console.error(
      "Usage: node approved-file.mjs --gateway http://127.0.0.1:PORT",
    );
    process.exitCode = 1;
  } else {
    try {
      const result = await createApprovedFile({
        gateway: args[1],
        onState(state) {
          if (state.stage === "submitted") {
            console.log(
              `Action: ${state.toolCallId}\nReview: ${state.reviewUrl}\nFile after approval: ${state.outputPath}`,
            );
            console.log(
              "Waiting for your decision (up to 15 minutes). No file has been written.",
            );
          } else if (state.stage === "completed") {
            console.log(
              `Created: ${state.outputPath}\nOutcome recorded: executed\nOpen Audit in ActionProxy to inspect the lifecycle.`,
            );
          } else {
            console.log(`Action ${state.status}. This runner wrote no file.`);
          }
        },
      });
      if (!result.created) process.exitCode = 2;
    } catch (error) {
      console.error(error instanceof Error ? error.message : String(error));
      console.error(
        "No automatic retry. If you stopped waiting, inspect the printed action in ActionProxy and reject any pending proposal you no longer need.",
      );
      process.exitCode = 1;
    }
  }
}
