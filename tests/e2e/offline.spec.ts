import { expect, test } from "@playwright/test";
import { requireSession } from "./helpers";

test("unauthenticated visitors are sent to onboarding", async ({ page }) => {
  await page.context().clearCookies();
  await page.goto("/scans");
  await expect(page).toHaveURL(/\/login$/);
});

test("DEMO scan end to end: findings, coverage, partial banner, paths, export", async ({ page }) => {
  requireSession();
  await page.goto("/login");
  await page.getByLabel("DEMO", { exact: true }).check();
  await page.getByLabel("Source name").fill(`demo-e2e-${Date.now()}`);
  await page.getByRole("button", { name: "Create source and start scan" }).click();
  const link = page.getByRole("status").getByRole("link");
  await expect(link).toBeVisible();
  await link.click();

  // The worker publishes the snapshot; the DEMO fixture has PARTIAL IAM coverage.
  await expect(page.getByText("PARTIAL scan")).toBeVisible({ timeout: 90_000 });
  await expect(page.getByRole("cell", { name: "aws.iam" }).first()).toBeVisible();
  await expect(page.getByRole("link", { name: "S3-01" }).first()).toBeVisible();
  await expect(page.getByRole("heading", { name: "Coverage gaps (UNKNOWN / ERROR)" })).toBeVisible();

  // Finding detail shows factors and the formula.
  await page.getByRole("link", { name: "S3-01" }).first().click();
  await expect(page.getByText("P = min(100, 15*S + 10*E + 8*C + 4*G)")).toBeVisible();
  await page.goBack();

  // Potential paths, after the projection is READY.
  await page.getByRole("link", { name: "Potential paths" }).click();
  await expect(page.getByRole("note")).toContainText("Potential path, not demonstrated access");
  await expect(page.getByRole("heading", { name: /Paths \(\d+\)/ })).toBeVisible({ timeout: 60_000 });

  // Sanitized export.
  const scanId = page.url().split("/").pop() ?? "";
  const res = await page.request.get(`/api/v1/scans/${scanId}/export?format=csv`);
  expect(res.ok()).toBeTruthy();
  const csv = await res.text();
  expect(csv).toContain("policy_id,severity");
  expect(csv).not.toContain("CSPM-CANARY");
});
