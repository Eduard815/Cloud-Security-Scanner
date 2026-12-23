import { chromium, expect, type FullConfig } from "@playwright/test";
import { authFile } from "./auth-file";

// One sign-in through the UI per run. POST /session is rate-limited per client
// (burst 5, then one every 12 s) against token guessing, so tests reuse this session.
export default async function globalSetup(config: FullConfig) {
  const token = process.env.CSPM_E2E_TOKEN;
  if (!token) return; // every test skips itself
  const { baseURL, channel } = config.projects[0].use;
  const browser = await chromium.launch(channel ? { channel } : {});
  try {
    const page = await browser.newPage({ baseURL });
    await page.goto("/login");
    await page.getByLabel("API token").fill(token);
    await page.getByRole("button", { name: "Sign in" }).click();
    await expect(page.getByRole("status")).toContainText("Signed in as operator");
    await page.context().storageState({ path: authFile });
  } finally {
    await browser.close();
  }
}
