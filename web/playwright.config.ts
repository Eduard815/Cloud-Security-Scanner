import { defineConfig } from "@playwright/test";
import { authFile } from "../tests/e2e/auth-file";

// E2E runs against the Compose stack (make up) or `npm run dev` + api + worker.
// The operator token is read from CSPM_E2E_TOKEN (never committed). global-setup signs in
// once through the UI and every test reuses that session (sign-in is rate-limited).
export default defineConfig({
  testDir: "../tests/e2e",
  globalSetup: "../tests/e2e/global-setup.ts",
  globalTeardown: "../tests/e2e/global-teardown.ts",
  timeout: 120_000,
  retries: 0,
  reporter: [["list"], ["html", { open: "never", outputFolder: "playwright-report" }]],
  use: {
    baseURL: process.env.CSPM_UI_URL ?? "http://127.0.0.1:3000",
    trace: "retain-on-failure",
    ...(process.env.CSPM_E2E_TOKEN ? { storageState: authFile } : {}),
    // Locally an installed browser can be used without downloading one (e.g. CSPM_E2E_CHANNEL=msedge);
    // CI uses Playwright's own Chromium.
    ...(process.env.CSPM_E2E_CHANNEL ? { channel: process.env.CSPM_E2E_CHANNEL } : {}),
  },
});
