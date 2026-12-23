"use client";

import Link from "next/link";
import { useState } from "react";
import { post, randomKey, useApi, ApiError, type Page, type Scan, type Source } from "@/lib/api";
import { Badge, ErrorBox, StateView, fmtTime } from "@/components/ui";

export default function Scans() {
  const [cursor, setCursor] = useState("");
  const scans = useApi<Page<Scan>>(`/scans?limit=25${cursor ? `&cursor=${encodeURIComponent(cursor)}` : ""}`, 3000);
  const sources = useApi<{ items: Source[] }>("/sources");
  const [error, setError] = useState<ApiError>();

  async function rescan(sourceId: string, importId?: string) {
    setError(undefined);
    try {
      await post("/scans", { source_id: sourceId, ...(importId ? { import_id: importId } : {}) }, { "Idempotency-Key": randomKey() });
      scans.reload();
    } catch (e) {
      setError(e as ApiError);
    }
  }
  async function cancel(id: string) {
    setError(undefined);
    try {
      await post(`/scans/${id}/cancel`, {});
      scans.reload();
    } catch (e) {
      setError(e as ApiError);
    }
  }

  return (
    <>
      <h1>Scans</h1>
      {error ? <ErrorBox error={error} /> : null}
      <StateView q={scans} empty={(d) => d.items.length === 0}>
        {(d) => (
          <table>
            <thead>
              <tr>
                <th>Scan</th>
                <th>Source</th>
                <th>Status / phase</th>
                <th>Coverage</th>
                <th>Graph</th>
                <th>Created</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {d.items.map((s) => {
                const src = sources.data?.items.find((x) => x.id === s.source_id);
                const running = !["COMPLETED", "PARTIAL", "FAILED", "CANCELLED"].includes(s.status);
                return (
                  <tr key={s.id}>
                    <td className="mono">
                      <Link href={`/scans/${s.id}`}>{s.id.slice(0, 8)}</Link>
                    </td>
                    <td>
                      {src?.name ?? "?"} <span className="muted">({src?.mode})</span>
                    </td>
                    <td>
                      <Badge value={s.status} /> <span className="muted">{s.phase}</span>
                      {s.error_code ? <div className="muted">{s.error_code}: {s.error_message}</div> : null}
                    </td>
                    <td>
                      {s.coverage.map((c) => (
                        <div key={c.collector + c.region}>
                          <span className="mono">{c.collector}</span> {c.region} <Badge value={c.status} />
                        </div>
                      ))}
                    </td>
                    <td>
                      <Badge value={s.graph_state} />
                    </td>
                    <td>{fmtTime(s.created_at)}</td>
                    <td>
                      {running ? (
                        <button onClick={() => cancel(s.id)} aria-label={`cancel scan ${s.id}`}>
                          Cancel
                        </button>
                      ) : (
                        <button onClick={() => rescan(s.source_id, s.import_id)} aria-label={`retry scan of source ${s.source_id}`}>
                          Scan again
                        </button>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </StateView>
      <div className="row">
        {cursor ? <button onClick={() => setCursor("")}>First page</button> : null}
        {scans.data?.next_cursor ? <button onClick={() => setCursor(scans.data?.next_cursor ?? "")}>Next page</button> : null}
      </div>
    </>
  );
}
