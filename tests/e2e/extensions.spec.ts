import path from "node:path";
import { expect, test, type Page } from "@playwright/test";
import { repoRoot, requireSession, waitForScan } from "./helpers";

// E1/E2 through the UI: a Kubernetes manifest import and the Azure DEMO subscription,
// created from the onboarding form and followed to findings, inventory and graph.

const manifests = path.join(repoRoot, "internal", "collect", "k8s", "testdata", "manifests", "app.yaml");

async function create(page: Page, mode: string, name: string, fill?: () => Promise<void>): Promise<string> {
  await page.goto("/login");
  await page.getByLabel(mode, { exact: true }).check();
  await page.getByLabel("Source name").fill(name);
  if (fill) await fill();
  await page.getByRole("button", { name: "Create source and start scan" }).click();
  const link = page.getByRole("status").getByRole("link");
  await expect(link).toBeVisible();
  return ((await link.textContent()) ?? "").trim();
}

async function pagesRender(page: Page, scan: string, rule: RegExp) {
  await page.goto(`/scans/${scan}`);
  await expect(page.getByRole("link", { name: rule }).first()).toBeVisible({ timeout: 60_000 });
  await page.getByRole("link", { name: rule }).first().click();
  await expect(page.getByRole("heading", { level: 1, name: rule })).toBeVisible();
  for (const [url, heading] of [
    [`/scans/${scan}/inventory`, "Inventory"],
    [`/graph/${scan}`, "Graph"],
    [`/paths/${scan}`, "Potential paths"],
  ] as const) {
    await page.goto(url);
    await expect(page.getByRole("heading", { level: 1, name: heading })).toBeVisible();
    await expect(page.getByText("This page couldn’t load")).toHaveCount(0);
  }
}

test("Kubernetes manifests: import, findings with defaulted values, secrets never stored", async ({ page }) => {
  requireSession();
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(`${page.url()}: ${e.message}`));
  const ws = `e2e-${Date.now()}`;
  const scan = await create(page, "Kubernetes manifests", `k8s-${ws}`, async () => {
    await page.getByLabel("Repository").fill("lab/e2e");
    await page.getByLabel("Workspace").fill(ws);
    await page.getByLabel("Manifests YAML").setInputFiles(manifests);
  });
  expect(await waitForScan(page, scan)).toBe("COMPLETED");
  await pagesRender(page, scan, /^K8S-01/);

  const findings = (await (await page.request.get(`/api/v1/scans/${scan}/findings?status=active&limit=100`)).json()) as {
    items: { policy_id: string; confidence: string; resource_type: string }[];
  };
  const ids = new Set(findings.items.map((f) => f.policy_id));
  for (const id of ["K8S-01", "K8S-02", "K8S-04", "K8S-05", "K8S-06", "K8S-07", "K8S-10"]) expect(ids).toContain(id);
  // The export never contains values the importer must not keep (env values, args, annotations).
  const csv = await (await page.request.get(`/api/v1/scans/${scan}/export?format=json`)).text();
  for (const planted of ["ENV_VALUE", "ARG_VALUE", "LAST_APPLIED"]) expect(csv).not.toContain(planted);
  expect(errors).toEqual([]);
});

test("Azure DEMO: Resource Graph rows mapped, UNKNOWN gaps and MEDIUM confidence on documented defaults", async ({ page }) => {
  requireSession();
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(`${page.url()}: ${e.message}`));
  const scan = await create(page, "Azure DEMO", `azure-${Date.now()}`);
  expect(await waitForScan(page, scan)).toBe("COMPLETED");
  await pagesRender(page, scan, /^AZ-STG-01/);
  await page.goto(`/scans/${scan}`);
  await expect(page.getByRole("heading", { name: "Coverage gaps (UNKNOWN / ERROR)" })).toBeVisible();
  await expect(page.getByRole("cell", { name: "azure.storage" }).first()).toBeVisible();

  const findings = (await (await page.request.get(`/api/v1/scans/${scan}/findings?status=active&limit=100`)).json()) as {
    items: { policy_id: string; confidence: string; resource_name: string }[];
  };
  const tls = findings.items.find((f) => f.policy_id === "AZ-STG-03" && f.resource_name === "cspmlabweb");
  expect(tls?.confidence).toBe("MEDIUM"); // minimumTlsVersion unset: documented default, not a read value
  // Coverage extension C1 (ADR-0011): Key Vault, SQL and App Service rows of the DEMO.
  const purge = findings.items.find((f) => f.policy_id === "AZ-KV-01" && f.resource_name === "cspm-lab-kv");
  expect(purge?.confidence).toBe("MEDIUM"); // enablePurgeProtection absent: documented default (off)
  expect(findings.items.some((f) => f.policy_id === "AZ-SQL-01" && f.resource_name === "cspm-lab-sql")).toBe(true);
  expect(findings.items.filter((f) => f.policy_id.startsWith("AZ-")).length).toBe(19);
  expect(errors).toEqual([]);
});
