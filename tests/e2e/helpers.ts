import path from "node:path";
import { expect, test, type Page } from "@playwright/test";

export const token = process.env.CSPM_E2E_TOKEN ?? "";
export const repoRoot = path.resolve(__dirname, "..", "..");
export const goldenPlan = path.join(repoRoot, "lab", "fixtures", "terraform", "golden-web.plan.json");

/** Skips the test when no token is given; otherwise the operator session of global-setup.ts is in use. */
export function requireSession() {
  test.skip(!token, "CSPM_E2E_TOKEN not set: E2E NOT RUN");
}

/** Creates a source through the onboarding form, starts its scan and returns the scan id. */
export async function startScan(page: Page, mode: "DEMO" | "OFFLINE", name: string, planFile?: string): Promise<string> {
  await page.goto("/login");
  await page.getByLabel(mode, { exact: true }).check();
  await page.getByLabel("Source name").fill(name);
  if (planFile) await page.getByLabel("Plan JSON").setInputFiles(planFile);
  await page.getByRole("button", { name: "Create source and start scan" }).click();
  const link = page.getByRole("status").getByRole("link");
  await expect(link).toBeVisible();
  return ((await link.textContent()) ?? "").trim();
}

/** Waits until the worker has published the scan's snapshot; returns the final status. */
export async function waitForScan(page: Page, scanId: string): Promise<string> {
  let status = "";
  await expect
    .poll(
      async () => {
        const r = await page.request.get(`/api/v1/scans/${scanId}`);
        const s = (await r.json()) as { status: string; snapshot_id?: string };
        status = s.status;
        return s.snapshot_id ? s.status : "";
      },
      { timeout: 90_000, intervals: [1_000] },
    )
    .toMatch(/^(COMPLETED|PARTIAL)$/);
  return status;
}
