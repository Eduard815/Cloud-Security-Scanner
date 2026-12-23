import { execFileSync } from "node:child_process";
import { mkdirSync } from "node:fs";
import path from "node:path";
import { expect, test, type Page } from "@playwright/test";
import { goldenPlan, repoRoot, requireSession, startScan, waitForScan } from "../helpers";

// Takes the README screenshots (docs/screenshots) on the running stack, following the main
// flow: plan scan, finding, coverage, potential paths, drift, remediation.
// Run: cd web && CSPM_E2E_TOKEN=... npx playwright test -c playwright.screenshots.config.ts
// Needs the stack with the lab repository and, for a VALIDATED remediation, the provider mirror.

const shots = path.join(repoRoot, "docs", "screenshots");
const labRepo = path.join(repoRoot, "infra", "compose", "repos", "golden-web");

function freshLabCommit(): string {
  const env = { ...process.env, GIT_AUTHOR_NAME: "cspm demo", GIT_AUTHOR_EMAIL: "demo@example.invalid", GIT_COMMITTER_NAME: "cspm demo", GIT_COMMITTER_EMAIL: "demo@example.invalid" };
  return execFileSync("git", ["-C", labRepo, "commit-tree", "HEAD^{tree}", "-p", "HEAD", "-m", `screenshots ${Date.now()}`], { encoding: "utf8", env }).trim();
}

const shot = (page: Page, name: string) => page.screenshot({ path: path.join(shots, name) });

test("README screenshots of the demo scenario", async ({ page }) => {
  requireSession();
  test.setTimeout(10 * 60_000);
  mkdirSync(shots, { recursive: true });

  // 1. A labelled Terraform plan, imported OFFLINE; a finding with its evidence and priority.
  const planScan = await startScan(page, "OFFLINE", `shots-plan-${Date.now()}`, goldenPlan);
  await waitForScan(page, planScan);
  await page.goto(`/scans/${planScan}`);
  await expect(page.getByRole("heading", { name: "Findings" })).toBeVisible();
  await shot(page, "01-plan-scan.png");
  await page.getByRole("link", { name: "S3-01" }).first().click();
  await expect(page.getByText("P = min(100, 15*S + 10*E + 8*C + 4*G)")).toBeVisible();
  await shot(page, "02-finding.png");

  // 2. The DEMO account: a PARTIAL scan, where unread data stays UNKNOWN.
  const demoScan = await startScan(page, "DEMO", `shots-aws-${Date.now()}`);
  await waitForScan(page, demoScan);
  await page.goto(`/scans/${demoScan}`);
  await expect(page.getByText("PARTIAL scan")).toBeVisible();
  await expect(page.getByRole("cell", { name: "aws.iam" }).first()).toBeVisible();
  await shot(page, "03-partial-coverage.png");

  // 3. Potential paths and choke points of the plan.
  await page.goto(`/paths/${planScan}`);
  await expect(page.getByRole("heading", { name: /Paths \(\d+\)/ })).toBeVisible({ timeout: 60_000 });
  await shot(page, "04-paths.png");

  // 4. A drift on a security field, against a baseline confirmed as applied.
  await page.goto("/drift");
  await page.getByLabel("Baseline (terraform scan)").selectOption(planScan);
  await page.getByLabel("Observed (aws scan)").selectOption(demoScan);
  await page.getByLabel("Commit", { exact: true }).fill("4f9d2c1a7b");
  await page.getByLabel("Workspace", { exact: true }).fill("lab/golden-web/default");
  await page.getByLabel("Account id", { exact: true }).fill("111122223333");
  await page.getByRole("button", { name: "Compare" }).click();
  await page.getByRole("status").getByRole("link").click();
  await expect(page.getByLabel("pass DRIFT", { exact: true })).toBeVisible({ timeout: 60_000 });
  await page.getByRole("row").filter({ hasText: "public_access_block.block_public_acls" }).filter({ hasText: "customer_data" }).scrollIntoViewIfNeeded();
  await shot(page, "05-drift.png");

  // 5. A remediation proposal, validated in the restricted runner.
  const findings = (await (await page.request.get(`/api/v1/scans/${planScan}/findings?status=active&limit=100`)).json()) as {
    items: { id: string; policy_id: string; remediation_template_id?: string }[];
  };
  const target = findings.items.find((f) => f.policy_id === "S3-01" && f.remediation_template_id === "s3-block-public-access")!;
  await page.goto(`/findings/${target.id}`);
  await page.getByLabel("base commit").fill(freshLabCommit());
  await page.getByRole("button", { name: "Propose s3-block-public-access" }).click();
  await page.getByRole("status").getByRole("link").click();
  await expect(page.getByLabel(/^status (VALIDATED|INCOMPLETE)$/)).toBeVisible({ timeout: 180_000 });
  await shot(page, "06-remediation.png");

  // The overview.
  await page.goto("/");
  await expect(page.getByText("coverage entries complete")).toBeVisible();
  await shot(page, "07-overview.png");
});

// E1/E2: the live scan of the local kind lab (source "kind-lab", see scripts/kind_lab.py and
// infra/compose/docker-compose.kind.yml) and the Azure DEMO subscription.
test("README screenshots of the Kubernetes and Azure extensions", async ({ page }) => {
  requireSession();
  test.setTimeout(5 * 60_000);
  mkdirSync(shots, { recursive: true });
  const sources = (await (await page.request.get("/api/v1/sources")).json()) as { items: { id: string; name: string; provider: string }[] };
  const kind = sources.items.find((s) => s.name === "kind-lab" && s.provider === "kubernetes");
  test.skip(!kind, "no kind-lab source: run scripts/kind_lab.py up and a Kubernetes LIVE scan first");
  const scans = (await (await page.request.get("/api/v1/scans?limit=100")).json()) as { items: { id: string; source_id: string; status: string }[] };
  const k8sScan = scans.items.find((s) => s.source_id === kind!.id && s.status === "COMPLETED")!;
  await page.goto(`/scans/${k8sScan.id}`);
  await expect(page.getByRole("link", { name: "K8S-01" }).first()).toBeVisible();
  await page.getByRole("heading", { name: "Findings", exact: true }).evaluate((el) => el.scrollIntoView({ block: "start" }));
  await shot(page, "08-kubernetes-live.png");
  const findings = (await (await page.request.get(`/api/v1/scans/${k8sScan.id}/findings?status=active&limit=100`)).json()) as {
    items: { id: string; policy_id: string; resource_name: string }[];
  };
  const priv = findings.items.find((f) => f.policy_id === "K8S-01" && f.resource_name.includes("system-monitor"))!;
  await page.goto(`/findings/${priv.id}`);
  await expect(page.getByText("P = min(100, 15*S + 10*E + 8*C + 4*G)")).toBeVisible();
  await shot(page, "09-kubernetes-finding.png");

  await page.goto("/login");
  await page.getByLabel("Azure DEMO", { exact: true }).check();
  await page.getByLabel("Source name").fill(`shots-azure-${Date.now()}`);
  await page.getByRole("button", { name: "Create source and start scan" }).click();
  const link = page.getByRole("status").getByRole("link");
  await expect(link).toBeVisible();
  const azScan = ((await link.textContent()) ?? "").trim();
  await waitForScan(page, azScan);
  await expect
    .poll(async () => ((await (await page.request.get(`/api/v1/scans/${azScan}`)).json()) as { graph_state: string }).graph_state, { timeout: 60_000 })
    .toBe("READY");
  await page.goto(`/scans/${azScan}`);
  await expect(page.getByRole("link", { name: "AZ-STG-01" }).first()).toBeVisible();
  await shot(page, "10-azure-demo.png");
});
