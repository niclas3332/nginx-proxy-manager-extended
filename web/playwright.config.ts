import { defineConfig, devices } from "@playwright/test";

// End-to-end smoke tests against the container image (`make e2e`): the admin UI on 127.0.0.1:18081 (self-signed TLS),
// nginx on 127.0.0.1:18080. The tests run in order on one fresh instance.
export default defineConfig({
  testDir: "./e2e",
  globalSetup: "./e2e/global-setup.ts",
  fullyParallel: false,
  workers: 1,
  forbidOnly: !!process.env.CI,
  retries: process.env.CI ? 1 : 0,
  reporter: process.env.CI ? [["list"], ["github"]] : "list",
  use: {
    baseURL: process.env.NPME_E2E_URL ?? "https://127.0.0.1:18081",
    ignoreHTTPSErrors: true,
    trace: "on-first-retry",
  },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"] } }],
});
