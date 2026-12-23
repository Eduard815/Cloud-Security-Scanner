"use client";

import { useParams } from "next/navigation";
import { useState } from "react";
import { useApi, type PathsView } from "@/lib/api";
import { Badge, Disclaimer, Range, ScanLinks, StateView } from "@/components/ui";

export default function Paths() {
  const { id } = useParams<{ id: string }>();
  const [minConf, setMinConf] = useState("");
  const q = useApi<PathsView>(`/scans/${id}/paths${minConf ? `?min_confidence=${minConf}` : ""}`, 5000);
  return (
    <>
      <h1>Potential paths</h1>
      <ScanLinks id={id} />
      <Disclaimer />
      <form className="row" onSubmit={(e) => e.preventDefault()}>
        <label>
          Minimum confidence
          <select value={minConf} onChange={(e) => setMinConf(e.target.value)}>
            <option value="">any</option>
            <option>HIGH</option>
            <option>MEDIUM</option>
            <option>LOW</option>
          </select>
        </label>
      </form>
      <StateView q={q}>
        {(v) =>
          v.graph_state !== "READY" ? (
            <p role="status">
              Graph projection <Badge value={v.graph_state} />: paths are computed only on a READY projection (GRAPH_PENDING).
            </p>
          ) : (
            <>
              {v.truncated ? <p className="panel warn">Search truncated ({v.truncate_reason}): more paths may exist.</p> : null}
              <h2>Choke points</h2>
              {v.choke_points.length === 0 ? (
                <p className="muted">None.</p>
              ) : (
                <table>
                  <thead>
                    <tr>
                      <th>Node</th>
                      <th>Paths cut</th>
                    </tr>
                  </thead>
                  <tbody>
                    {v.choke_points.slice(0, 10).map((c) => (
                      <tr key={c.node_key}>
                        <td className="mono">{c.node_key}</td>
                        <td>{c.paths_cut}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
              <h2>Paths ({v.paths.length}), ordered by priority</h2>
              {v.paths.length === 0 ? <p className="muted">No potential path to a resource classified sensitive.</p> : null}
              {v.paths.map((p) => (
                <section key={p.path_id} className="panel" aria-label={`path ${p.path_id}`}>
                  <div>
                    Priority <strong><Range min={p.priority.min} max={p.priority.max} /></strong> · confidence <Badge value={p.confidence} kind={p.confidence === "HIGH" ? "fail" : "unknown"} /> ·
                    destination <span className="mono">{p.destination}</span>
                  </div>
                  <ol className="steps">
                    {p.steps.map((s, i) => (
                      <li key={i}>
                        <span className="mono">{s.from}</span> —{s.kind}→ <span className="mono">{s.to}</span> <Badge value={s.state} />{" "}
                        <span className="muted">evidence: {s.evidence_ref}</span>
                      </li>
                    ))}
                  </ol>
                </section>
              ))}
            </>
          )
        }
      </StateView>
    </>
  );
}
