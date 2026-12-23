"use client";

import Link from "next/link";
import { useState } from "react";
import { post, useApi, ApiError, type Page, type Scan, type Source } from "@/lib/api";
import { ErrorBox } from "@/components/ui";

export default function Drift() {
  const scans = useApi<Page<Scan>>("/scans?limit=50");
  const sources = useApi<{ items: Source[] }>("/sources");
  const [baseline, setBaseline] = useState("");
  const [observed, setObserved] = useState("");
  const [commit, setCommit] = useState("");
  const [workspace, setWorkspace] = useState("");
  const [account, setAccount] = useState("");
  const [created, setCreated] = useState<string>();
  const [error, setError] = useState<ApiError>();
  const done = (scans.data?.items ?? []).filter((s) => s.snapshot_id);
  const provider = (s: Scan) => sources.data?.items.find((x) => x.id === s.source_id)?.provider;

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setError(undefined);
    try {
      const confirmation = commit ? { commit, workspace, applied_at: new Date().toISOString(), account_id: account } : undefined;
      const r = await post<{ comparison_id: string }>("/drift/comparisons", { baseline_id: baseline, observed_id: observed, ...(confirmation ? { confirmation } : {}) });
      setCreated(r.comparison_id);
    } catch (err) {
      setError(err as ApiError);
    }
  }

  return (
    <>
      <h1>Drift</h1>
      <p className="muted">
        Drift is concluded only against a baseline confirmed as applied (commit, workspace, date, account). Without confirmation the result is
        INTENT_VS_LIVE. Mapping uses confirmed identifiers or operator selection; otherwise UNMAPPED or AMBIGUOUS.
      </p>
      <form className="panel" onSubmit={submit}>
        <div className="row">
          <label>
            Baseline (terraform scan)
            <select value={baseline} onChange={(e) => setBaseline(e.target.value)} required>
              <option value="">choose</option>
              {done.filter((s) => provider(s) === "terraform").map((s) => (
                <option key={s.id} value={s.id}>
                  {s.id.slice(0, 8)} {s.created_at}
                </option>
              ))}
            </select>
          </label>
          <label>
            Observed (aws scan)
            <select value={observed} onChange={(e) => setObserved(e.target.value)} required>
              <option value="">choose</option>
              {done.filter((s) => provider(s) === "aws").map((s) => (
                <option key={s.id} value={s.id}>
                  {s.id.slice(0, 8)} {s.created_at}
                </option>
              ))}
            </select>
          </label>
        </div>
        <fieldset className="row" style={{ border: 0, padding: 0 }}>
          <legend className="muted">Confirmation that the baseline was applied (optional)</legend>
          <label>
            Commit
            <input value={commit} onChange={(e) => setCommit(e.target.value)} />
          </label>
          <label>
            Workspace
            <input value={workspace} onChange={(e) => setWorkspace(e.target.value)} />
          </label>
          <label>
            Account id
            <input value={account} onChange={(e) => setAccount(e.target.value)} />
          </label>
        </fieldset>
        <button className="primary" type="submit">
          Compare
        </button>
      </form>
      {created ? (
        <p role="status">
          Comparison queued: <Link href={`/drift/${created}`}>{created}</Link>
        </p>
      ) : null}
      {error ? <ErrorBox error={error} /> : null}
    </>
  );
}
