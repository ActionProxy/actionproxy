import { test as base } from "@playwright/test";
import { copyFileSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildApp } from "../../../../server/src/app";

export { expect, type Locator, type Page } from "@playwright/test";

// A failed scenario must not leave pending requests, approvers or policy
// changes in the next one. Bind the gateway before any page can send requests.
export const test = base.extend<{ gateway: void }>({
  gateway: [
    async ({}, use) => {
      const dataDir = mkdtempSync(join(tmpdir(), "actionproxy-community-e2e-"));
      try {
        const policyPath = join(dataDir, "policy.yaml");
        copyFileSync(
          new URL(
            "../../../../server/src/policies/default.policy.yaml",
            import.meta.url,
          ),
          policyPath,
        );
        const port = Number(process.env.ACTIONPROXY_E2E_SERVER_PORT ?? 8787);
        const host = "127.0.0.1";
        const app = await buildApp({
          dataDir,
          host,
          localExecution: { mode: "mock" },
          logLevel: "warn",
          policyPath,
          port,
          storage: {
            mode: "memory",
            sqlitePath: join(dataDir, "unused.sqlite"),
          },
        });
        try {
          await app.listen({ host, port });
          await use();
        } finally {
          await app.close();
        }
      } finally {
        rmSync(dataDir, { recursive: true, force: true });
      }
    },
    { auto: true },
  ],
});
