import { defineConfig } from "@playwright/test";
import { authFile } from "../tests/e2e/auth-file";

// Takes the README screenshots (docs/screenshots) against the running stack.
// Not part of the test suite.
export default defineConfig({
  testDir: "../tests/e2e/demo",
  testMatch: "screenshots.ts",
  globalSetup: "../tests/e2e/global-setup.ts",
  globalTeardown: "../tests/e2e/global-teardown.ts",
  workers: 1,
  retries: 0,
  reporter: [["list"]],
  use: {
    baseURL: process.env.CSPM_UI_URL ?? "http://127.0.0.1:3000",
    viewport: { width: 1280, height: 720 },
    ...(process.env.CSPM_E2E_TOKEN ? { storageState: authFile } : {}),
    ...(process.env.CSPM_E2E_CHANNEL ? { channel: process.env.CSPM_E2E_CHANNEL } : {}),
  },
});
