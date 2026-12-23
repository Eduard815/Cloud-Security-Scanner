import { execFileSync } from "node:child_process";
import path from "node:path";
import { expect, test, type Page } from "@playwright/test";
import { goldenPlan, repoRoot, requireSession, startScan, waitForScan } from "./helpers";

// The lab clone made by `python lab/generate/make_lab_repo.py`, mounted into the worker at /repos.
const labRepo = path.join(repoRoot, "infra", "compose", "repos", "golden-web");
const REPO = "lab/golden-web";
// Set where the stack's worker has terraform and a provider mirror (CSPM_TF_MIRROR_DIR):
// the proposal must then be VALIDATED (fmt, validate and re-evaluation on fresh plans), not INCOMPLETE.
const expectValidated = process.env.CSPM_E2E_EXPECT_VALIDATED === "1";

function git(...args: string[]): string {
  const id = { GIT_AUTHOR_NAME: "cspm e2e", GIT_AUTHOR_EMAIL: "e2e@example.invalid", GIT_COMMITTER_NAME: "cspm e2e", GIT_COMMITTER_EMAIL: "e2e@example.invalid" };
  try {
    return execFileSync("git", ["-C", labRepo, ...args], { encoding: "utf8", env: { ...process.env, ...id } }).trim();
  } catch {
    return "";
  }
}

// A new commit object with the lab tree for each run. The same request for the same commit
// returns the existing proposal (an earlier run may have approved it), so each run needs its
// own base commit. No branch moves: HEAD stays the generator's commit.
const freshLabCommit = () => git("commit-tree", "HEAD^{tree}", "-p", "HEAD", "-m", `e2e run ${Date.now()}`);

/** Scans the lab plan and returns the finding of a policy with the given template (skips when remediation is not configured). */
async function prepare(page: Page, policy: string, template: string): Promise<string> {
  requireSession();
  const settings = (await (await page.request.get("/api/v1/settings")).json()) as {
    integrations?: { github_app?: { allowed_repositories?: string[] } };
  };
  test.skip(
    !git("rev-parse", "HEAD") || !(settings.integrations?.github_app?.allowed_repositories ?? []).includes(REPO),
    `remediation not configured: run lab/generate/make_lab_repo.py and start Compose with CSPM_ALLOWED_REPOS=${REPO} CSPM_REPOS=${REPO}=/repos/golden-web`,
  );
  const scan = await startScan(page, "OFFLINE", `tf-rem-${policy}-${Date.now()}`, goldenPlan);
  expect(await waitForScan(page, scan)).toBe("COMPLETED");
  const findings = (await (await page.request.get(`/api/v1/scans/${scan}/findings?status=active&limit=100`)).json()) as {
    items: { id: string; policy_id: string; remediation_template_id?: string }[];
  };
  const finding = findings.items.find((f) => f.policy_id === policy && f.remediation_template_id === template);
  expect(finding, `the lab plan yields a ${policy} finding with the ${template} template`).toBeTruthy();
  return finding!.id;
}

/** Requests a proposal at the given base commit from the finding page; returns the status line. */
async function request(page: Page, finding: string, template: string, base: string) {
  await page.goto(`/findings/${finding}`);
  await expect(page.getByRole("heading", { name: "Remediation in code" })).toBeVisible();
  await expect(page.getByLabel("repository")).toHaveValue(REPO);
  const button = page.getByRole("button", { name: `Propose ${template}` });
  await expect(button).toBeDisabled(); // no base commit yet
  await page.getByLabel("base commit").fill(base);
  await button.click();
  const status = page.getByRole("status").filter({ hasText: "Proposal" });
  await expect(status).toBeVisible();
  return status;
}

/** Requests a proposal and opens it. */
async function propose(page: Page, finding: string, template: string, base: string) {
  await (await request(page, finding, template, base)).getByRole("link").click();
  await expect(page.getByRole("heading", { name: /^Remediation proposal / })).toBeVisible();
}

// The two templates of the plan (SPEC §12), each end to end through the UI, the API, the worker
// and git: patch, validation, approval bound to the patch hash; publication never clicked.
for (const s of [
  { policy: "S3-01", template: "s3-block-public-access", added: "block_public_policy     = true" },
  { policy: "S3-04", template: "s3-versioning", added: 'status = "Enabled"' },
]) {
  test(`remediation ${s.policy}: proposal, diff and validation, approval only with explicit acknowledgement`, async ({ page }) => {
    const finding = await prepare(page, s.policy, s.template);
    const sha = freshLabCommit();
    expect(sha).toMatch(/^[0-9a-f]{40}$/);
    await propose(page, finding, s.template, sha);

    // Proposal page: the worker produced a patch from a worktree at the base commit.
    const settled = expectValidated ? /^status VALIDATED$/ : /^status (INCOMPLETE|VALIDATED)$/;
    await expect(page.getByLabel(settled)).toBeVisible({ timeout: 180_000 });
    const diff = page.getByLabel("unified diff");
    await expect(diff).toContainText("main.tf");
    await expect(diff.locator(".add").filter({ hasText: s.added })).toBeVisible();
    const downloaded = await page.request.get(page.url().replace(/\/proposals\//, "/api/v1/proposals/") + "/diff");
    expect(downloaded.ok()).toBeTruthy();
    expect(await downloaded.text()).toContain(s.added);
    if (expectValidated) {
      for (const step of ["terraform_fmt_check", "terraform_validate", "reevaluation"]) {
        await expect(page.getByRole("row").filter({ hasText: step }).getByLabel("PASS PASS", { exact: true })).toBeVisible();
      }
      await expect(page.getByRole("row").filter({ hasText: "reevaluation" })).toContainText("target PASS, no regressions");
    }

    // Approval is bound to the patch hash; with incomplete validation it needs an explicit acknowledgement.
    const approve = page.getByRole("button", { name: "Approve this patch hash" });
    if (await page.getByLabel("status INCOMPLETE", { exact: true }).isVisible()) {
      await expect(page.getByText("VALIDATION_INCOMPLETE")).toBeVisible();
      await expect(approve).toBeDisabled();
      await page.getByLabel("I reviewed the diff and accept that validation is incomplete").check();
    }
    await approve.click();
    await expect(page.getByLabel("status APPROVED", { exact: true })).toBeVisible();

    // Publication is a separate, explicit step. This test never publishes.
    const publish = page.getByRole("button", { name: "Publish draft PR" });
    await expect(publish).toBeDisabled();
    await page.getByLabel("Open a draft pull request (no merge)").check();
    await expect(publish).toBeEnabled();

    // Requesting the same proposal again does not drop the approval.
    const proposalUrl = page.url();
    await expect(await request(page, finding, s.template, sha)).toContainText("already APPROVED: nothing was reset.");
    await page.goto(proposalUrl);
    await expect(page.getByLabel("status APPROVED", { exact: true })).toBeVisible();
  });
}

test("remediation: a proposal at a commit the clone does not have fails visibly", async ({ page }) => {
  const finding = await prepare(page, "S3-01", "s3-block-public-access");
  await propose(page, finding, "s3-block-public-access", "0".repeat(40));
  await expect(page.getByLabel("status FAILED", { exact: true })).toBeVisible({ timeout: 60_000 });
  await expect(page.getByRole("alert").filter({ hasText: "No patch could be produced" })).toContainText("WORKTREE_FAILED");
  await expect(page.getByText("validation pending")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Approve this patch hash" })).toHaveCount(0);
});
