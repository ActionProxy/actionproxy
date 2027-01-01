import { defineConfig, devices } from "@playwright/test";

function port(name: string, fallback: number) {
  const value = Number(process.env[name] ?? fallback);
  if (!Number.isInteger(value) || value < 1 || value > 65535)
    throw new Error(`Invalid port for ${name}`);
  return String(value);
}

const serverPort = port("ACTIONPROXY_E2E_SERVER_PORT", 8787);
const webPort = port("ACTIONPROXY_E2E_WEB_PORT", 5173);
if (serverPort === webPort) throw new Error("E2E ports must differ");

export default defineConfig({
  expect: { timeout: 10_000 },
  reporter: [["list"], ["html", { open: "never" }]],
  testDir: "./tests/e2e",
  testMatch: ["community.spec.ts", "community-*.spec.ts"],
  workers: 1,
  use: {
    baseURL: `http://127.0.0.1:${webPort}`,
    screenshot: "only-on-failure",
    trace: "retain-on-failure",
  },
  webServer: [
    {
      command: `corepack pnpm --filter @actionproxy/web exec vite --host 127.0.0.1 --port ${webPort} --strictPort`,
      env: {
        ACTIONPROXY_E2E_SERVER_PORT: serverPort,
        VITE_ACTIONPROXY_API_TOKEN: "",
      },
      reuseExistingServer: false,
      timeout: 30_000,
      url: `http://127.0.0.1:${webPort}`,
    },
  ],
  projects: [
    {
      name: "desktop",
      use: {
        ...devices["Desktop Chrome"],
        viewport: { height: 900, width: 1440 },
      },
    },
    {
      name: "tablet",
      use: {
        ...devices["Desktop Chrome"],
        hasTouch: true,
        viewport: { height: 1024, width: 768 },
      },
    },
    {
      name: "mobile-390",
      use: {
        ...devices["Desktop Chrome"],
        hasTouch: true,
        viewport: { height: 844, width: 390 },
      },
    },
    {
      name: "mobile-320",
      use: {
        ...devices["Desktop Chrome"],
        hasTouch: true,
        viewport: { height: 568, width: 320 },
      },
    },
  ],
});
