import { defineConfig } from "@playwright/test";

// Real-browser checks against a throwaway server (e2e/server.sh). Never point this at real data.
const hosted = process.env.KYNOTES_BROWSER_BRAND === "krotri";
// Members of a multi-tenant server that Go starts, with its KyIdentity (e2e/hosted_browser_test.go).
const members = Boolean(process.env.KYNOTES_E2E_AUTHORIZE);
const url = process.env.KYNOTES_E2E_URL ?? `http://127.0.0.1:${hosted ? 18081 : 18080}`;
// The checks create and delete accounts: only ever a loopback server.
if (!["127.0.0.1", "localhost", "[::1]"].includes(new URL(url).hostname)) throw new Error(`KYNOTES_E2E_URL must be a loopback server, not ${url}`);
export default defineConfig({
  testDir: "e2e",
  testMatch: members ? "*.hosted.ts" : hosted ? "legal.e2e.ts" : "*.e2e.ts",
  timeout: 180_000,
  workers: 1,
  forbidOnly: !!process.env.CI,
  retries: 0,
  // A stalled step fails on its own line instead of as an unnamed test timeout.
  use: { baseURL: url, browserName: "chromium", trace: "retain-on-failure", screenshot: "only-on-failure", actionTimeout: 60_000, navigationTimeout: 60_000 },
  webServer: process.env.KYNOTES_E2E_URL ? undefined : { command: hosted ? "node e2e/hosted-server.mjs" : "bash e2e/server.sh", url: hosted ? url : `${url}/readyz`, timeout: 180_000, reuseExistingServer: false, gracefulShutdown: { signal: "SIGTERM", timeout: 10_000 } },
});
