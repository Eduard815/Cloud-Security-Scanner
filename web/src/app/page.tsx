"use client";

import Link from "next/link";
import { useApi, type Finding, type Page, type Scan, type Source } from "@/lib/api";
import { Badge, Partial, StateView, fmtTime } from "@/components/ui";

export default function Overview() {
  const scans = useApi<Page<Scan>>("/scans?limit=20", 5000);
  const sources = useApi<{ items: Source[] }>("/sources");
  const latest = scans.data?.items.find((s) => s.status === "COMPLETED" || s.status === "PARTIAL");
  const findings = useApi<Page<Finding>>(latest ? `/scans/${latest.id}/findings?status=active&limit=100` : null);
  const modeOf = (s: Scan) => sources.data?.items.find((x) => x.id === s.source_id)?.mode ?? "?";
  const sev = (f: Finding[]) => ["critical", "high", "medium", "low"].map((k) => [k, f.filter((x) => x.severity === k).length] as const);

  return (
    <>
      <h1>Overview</h1>
      <StateView q={scans} empty={(d) => d.items.length === 0}>
        {(d) => (
          <>
            {latest ? (
              <section className="panel" aria-labelledby="latest-h">
                <h2 id="latest-h">
                  Latest scan <Link href={`/scans/${latest.id}`}>{latest.id.slice(0, 8)}</Link> <Badge value={latest.status} />{" "}
                  <Badge value={modeOf(latest) === "LIVE" ? "LIVE" : "FIXTURE / OFFLINE"} kind="mode" />
                </h2>
                <Partial status={latest.status} />
                <p className="muted">
                  Finished {fmtTime(latest.finished_at)} · policy {latest.policy_version} · graph <Badge value={latest.graph_state} />
                </p>
                <div className="grid">
                  {findings.data
                    ? sev(findings.data.items).map(([k, n]) => (
                        <div className="panel" key={k}>
                          <div className="stat">{n}</div>
                          <Badge value={k} /> active findings{findings.data?.next_cursor ? " (first 100)" : ""}
                        </div>
                      ))
                    : null}
                  <div className="panel">
                    <div className="stat">{String((latest.counts as Record<string, unknown>)["resources"] ?? "—")}</div>
                    resources
                  </div>
                  <div className="panel">
                    <div className="stat">
                      {latest.coverage.filter((c) => c.status === "COMPLETE").length}/{latest.coverage.length}
                    </div>
                    coverage entries complete
                  </div>
                  <div className="panel">
                    <div className="stat">{String((latest.counts as Record<string, unknown>)["unknown"] ?? 0)}</div>
                    UNKNOWN evaluations (coverage gaps, not passes)
                  </div>
                </div>
              </section>
            ) : null}
            <h2>Recent scans</h2>
            <table>
              <thead>
                <tr>
                  <th>Scan</th>
                  <th>Mode</th>
                  <th>Status</th>
                  <th>Created</th>
                </tr>
              </thead>
              <tbody>
                {d.items.map((s) => (
                  <tr key={s.id}>
                    <td className="mono">
                      <Link href={`/scans/${s.id}`}>{s.id}</Link>
                    </td>
                    <td>{modeOf(s)}</td>
                    <td>
                      <Badge value={s.status} />
                    </td>
                    <td>{fmtTime(s.created_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </>
        )}
      </StateView>
      {scans.data?.items.length === 0 ? (
        <p>
          No scans yet. Start with <Link href="/login">onboarding</Link> (DEMO needs no cloud account).
        </p>
      ) : null}
    </>
  );
}
