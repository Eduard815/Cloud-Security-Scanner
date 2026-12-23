"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { useState } from "react";
import { useApi, type Finding, type Page, type Scan, type Schemas } from "@/lib/api";
import { Badge, Partial, Range, ScanLinks, StateView, fmtTime } from "@/components/ui";

export default function ScanDetail() {
  const { id } = useParams<{ id: string }>();
  const scan = useApi<Scan>(`/scans/${id}`, 3000);
  const [severity, setSeverity] = useState("");
  const [status, setStatus] = useState("active");
  const [cursor, setCursor] = useState("");
  const published = scan.data?.snapshot_id;
  const q = new URLSearchParams({ limit: "50", status, ...(severity ? { severity } : {}), ...(cursor ? { cursor } : {}) });
  const findings = useApi<Page<Finding>>(published ? `/scans/${id}/findings?${q}` : null);
  const gaps = useApi<Schemas["GapList"]>(published ? `/scans/${id}/gaps` : null);

  return (
    <>
      <h1>Scan {id.slice(0, 8)}</h1>
      <ScanLinks id={id} />
      <StateView q={scan}>
        {(s) => (
          <>
            <Partial status={s.status} />
            <div className="panel">
              <Badge value={s.status} /> phase <span className="mono">{s.phase}</span> · graph <Badge value={s.graph_state} /> · policy{" "}
              <span className="mono">{s.policy_version}</span> · started {fmtTime(s.started_at)} · finished {fmtTime(s.finished_at)}
              {s.error_code ? (
                <div role="alert">
                  {s.error_code}: {s.error_message}
                </div>
              ) : null}
              <div className="muted">
                Counts: {Object.entries(s.counts as Record<string, unknown>).map(([k, v]) => `${k} ${v === null ? "N/A" : String(v)}`).join(" · ")}
              </div>
              <div className="muted">Compliance = PASS / (PASS + FAIL); UNKNOWN is shown separately and never counted as a pass.</div>
            </div>
            <h2>Coverage (per collector and region)</h2>
            <table>
              <thead>
                <tr>
                  <th>Collector</th>
                  <th>Region</th>
                  <th>Status</th>
                  <th>Pages</th>
                  <th>Items</th>
                  <th>Error code</th>
                  <th>Detail</th>
                </tr>
              </thead>
              <tbody>
                {s.coverage.map((c) => (
                  <tr key={c.collector + c.region}>
                    <td className="mono">{c.collector}</td>
                    <td>{c.region}</td>
                    <td>
                      <Badge value={c.status} />
                      {c.required ? <span className="muted"> required</span> : null}
                    </td>
                    <td>{c.pages}</td>
                    <td>{c.count}</td>
                    <td>{c.error_code}</td>
                    <td className="muted">{c.detail}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </>
        )}
      </StateView>

      {published ? (
        <>
          <h2>Findings</h2>
          <form className="row" onSubmit={(e) => e.preventDefault()}>
            <label>
              Severity
              <select value={severity} onChange={(e) => (setSeverity(e.target.value), setCursor(""))}>
                <option value="">all</option>
                {["critical", "high", "medium", "low"].map((x) => (
                  <option key={x}>{x}</option>
                ))}
              </select>
            </label>
            <label>
              Lifecycle
              <select value={status} onChange={(e) => (setStatus(e.target.value), setCursor(""))}>
                {["active", "NEW", "PERSISTING", "NOT_REASSESSED", "RESOLVED"].map((x) => (
                  <option key={x}>{x}</option>
                ))}
              </select>
            </label>
          </form>
          <StateView q={findings} empty={(d) => d.items.length === 0}>
            {(d) => (
              <table>
                <thead>
                  <tr>
                    <th>Priority</th>
                    <th>Severity</th>
                    <th>Confidence</th>
                    <th>Policy</th>
                    <th>Resource</th>
                    <th>Lifecycle</th>
                  </tr>
                </thead>
                <tbody>
                  {d.items.map((f) => (
                    <tr key={f.id}>
                      <td>
                        <Range min={f.priority.min} max={f.priority.max} />
                      </td>
                      <td>
                        <Badge value={f.severity} />
                      </td>
                      <td>
                        <Badge value={f.confidence} kind={f.confidence === "HIGH" ? "pass" : "unknown"} />
                      </td>
                      <td>
                        <Link href={`/findings/${f.id}`}>{f.policy_id}</Link> <span className="muted">{f.title}</span>
                      </td>
                      <td className="mono">{f.resource_name || f.resource_key}</td>
                      <td>
                        <Badge value={f.lifecycle} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </StateView>
          <div className="row">
            {cursor ? <button onClick={() => setCursor("")}>First page</button> : null}
            {findings.data?.next_cursor ? <button onClick={() => setCursor(findings.data?.next_cursor ?? "")}>Next page</button> : null}
          </div>
          <h2>Coverage gaps (UNKNOWN / ERROR)</h2>
          <StateView q={gaps} empty={(d) => d.items.length === 0}>
            {(d) => (
              <table>
                <thead>
                  <tr>
                    <th>Policy</th>
                    <th>Status</th>
                    <th>Reason</th>
                    <th>Resource</th>
                  </tr>
                </thead>
                <tbody>
                  {d.items.map((g) => (
                    <tr key={g.resource_key + g.policy_id}>
                      <td>{g.policy_id}</td>
                      <td>
                        <Badge value={g.status} />
                      </td>
                      <td>{g.reason_code}</td>
                      <td className="mono">{g.resource_key}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </StateView>
        </>
      ) : (
        <p className="muted">Results appear when the snapshot is published.</p>
      )}
    </>
  );
}
