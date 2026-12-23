import { expect, test } from "@playwright/test";
import { requireSession, startScan, waitForScan } from "./helpers";

// Every screen renders for a signed-in operator without a JavaScript error. The
// overview and scans pages once failed on a null coverage list from the API;
// no other test opened them signed in.
test("every page renders without a client error", async ({ page }) => {
  requireSession();
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(`${page.url()}: ${e.message}`));
  const scan = await startScan(page, "DEMO", `pages-${Date.now()}`);
  expect(await waitForScan(page, scan)).toBe("PARTIAL");
  const findings = (await (await page.request.get(`/api/v1/scans/${scan}/findings?status=active&limit=1`)).json()) as { items: { id: string }[] };

  for (const [url, heading] of [
    ["/", "Overview"],
    ["/scans", "Scans"],
    ["/drift", "Drift"],
    ["/settings", "Reports & settings"],
    [`/scans/${scan}`, `Scan ${scan.slice(0, 8)}`],
    [`/scans/${scan}/inventory`, "Inventory"],
    [`/graph/${scan}`, "Graph"],
    [`/paths/${scan}`, "Potential paths"],
    [`/findings/${findings.items[0].id}`, findings.items.length ? /^[A-Z0-9]+-\d+/ : ""],
  ] as const) {
    await page.goto(url);
    await expect(page.getByRole("heading", { level: 1, name: heading })).toBeVisible();
    await expect(page.getByText("This page couldn’t load")).toHaveCount(0);
  }
  // The overview and the scans list show the coverage that the list endpoint returns.
  await page.goto("/");
  await expect(page.getByText("coverage entries complete")).toBeVisible();
  await page.goto("/scans");
  await expect(page.getByRole("row").filter({ hasText: scan.slice(0, 8) }).getByText("aws.iam")).toBeVisible();
  expect(errors).toEqual([]);
});
