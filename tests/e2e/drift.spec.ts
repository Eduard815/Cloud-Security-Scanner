import { expect, test, type Page } from "@playwright/test";
import { goldenPlan, requireSession, startScan, waitForScan } from "./helpers";

type Confirmation = { commit: string; workspace: string; account: string };

async function compare(page: Page, baseline: string, observed: string, confirmation?: Confirmation) {
  await page.goto("/drift");
  await page.getByLabel("Baseline (terraform scan)").selectOption(baseline);
  await page.getByLabel("Observed (aws scan)").selectOption(observed);
  if (confirmation) {
    await page.getByLabel("Commit", { exact: true }).fill(confirmation.commit);
    await page.getByLabel("Workspace", { exact: true }).fill(confirmation.workspace);
    await page.getByLabel("Account id", { exact: true }).fill(confirmation.account);
  }
  await page.getByRole("button", { name: "Compare" }).click();
  await page.getByRole("status").getByRole("link").click();
  await expect(page.getByRole("heading", { name: "Drift comparison" })).toBeVisible();
}

test("drift: a confirmed baseline concludes DRIFT; without confirmation only intent versus live", async ({ page }) => {
  requireSession();
  const stamp = Date.now();
  // Baseline: the lab plan imported through the onboarding form. Observed: the DEMO account, where
  // block_public_acls of the customer data bucket was switched off outside Terraform.
  const baseline = await startScan(page, "OFFLINE", `tf-drift-${stamp}`, goldenPlan);
  const observed = await startScan(page, "DEMO", `demo-drift-${stamp}`);
  expect(await waitForScan(page, baseline)).toBe("COMPLETED");
  expect(await waitForScan(page, observed)).toBe("PARTIAL");

  const changedFlag = (p: Page) =>
    p.getByRole("row").filter({ hasText: "aws_s3_bucket.customer_data" }).filter({ hasText: "public_access_block.block_public_acls" });

  // Confirmed as applied: the difference is drift and DRIFT-01 fails on it.
  await compare(page, baseline, observed, { commit: "4f9d2c1a7b", workspace: "lab/golden-web/default", account: "111122223333" });
  await expect(page.getByLabel("status COMPLETED", { exact: true })).toBeVisible({ timeout: 60_000 });
  await expect(page.getByLabel("pass DRIFT", { exact: true })).toBeVisible();
  await expect(changedFlag(page)).toHaveCount(1);
  await expect(changedFlag(page).getByLabel("status DIFFERENT", { exact: true })).toBeVisible();
  await expect(changedFlag(page)).toContainText("true");
  await expect(changedFlag(page)).toContainText("false");
  await expect(changedFlag(page).getByLabel("status FAIL", { exact: true })).toBeVisible();

  // Same pair without confirmation: the difference is shown, but no drift verdict is drawn.
  await compare(page, baseline, observed);
  await expect(page.getByLabel("status COMPLETED", { exact: true })).toBeVisible({ timeout: 60_000 });
  await expect(page.getByLabel("unknown INTENT_VS_LIVE", { exact: true })).toBeVisible();
  await expect(page.getByText("The baseline is not confirmed as applied")).toBeVisible();
  await expect(changedFlag(page).getByLabel("status DIFFERENT", { exact: true })).toBeVisible();
  await expect(changedFlag(page).getByLabel("status NOT_APPLICABLE", { exact: true })).toBeVisible();
  await expect(page.getByLabel("status FAIL", { exact: true })).toHaveCount(0);
});
