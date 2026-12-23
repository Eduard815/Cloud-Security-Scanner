"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { useState } from "react";
import { post, useApi, ApiError, type Schemas } from "@/lib/api";
import { Badge, ErrorBox, Range, StateView, fmtTime } from "@/components/ui";

export default function FindingDetail() {
  const { id } = useParams<{ id: string }>();
  const q = useApi<Schemas["FindingDetail"]>(`/findings/${id}`);
  const settings = useApi<Schemas["Settings"]>("/settings");
  const [repo, setRepo] = useState("");
  const [sha, setSha] = useState("");
  const [error, setError] = useState<ApiError>();
  const [proposal, setProposal] = useState<{ id: string; state: string }>();
  const integrations = settings.data?.integrations as { github_app?: { allowed_repositories?: string[] } } | undefined;
  const repos = integrations?.github_app?.allowed_repositories ?? [];

  async function propose(template: string) {
    setError(undefined);
    try {
      const r = await post<{ proposal_id: string; state: string }>(`/findings/${id}/proposals`, {
        repository: repo || repos[0],
        base_sha: sha,
        template_id: template,
      });
      setProposal({ id: r.proposal_id, state: r.state });
    } catch (e) {
      setError(e as ApiError);
    }
  }

  return (
    <StateView q={q}>
      {({ finding: f, scan_id }) => {
        const ev = f.evidence as Record<string, unknown>;
        const factors = (f.priority.factors ?? {}) as Record<string, { min: number; max: number; known: boolean }>;
        return (
          <>
            <h1>
              {f.policy_id} <span className="muted">{f.title}</span>
            </h1>
            <p>
              <Link href={`/scans/${scan_id}`}>← scan</Link>
            </p>
            <div className="grid">
              <div className="panel">
                Severity <Badge value={f.severity} />
              </div>
              <div className="panel">
                Priority <strong><Range min={f.priority.min} max={f.priority.max} /></strong>
              </div>
              <div className="panel">
                Confidence <Badge value={f.confidence} kind={f.confidence === "HIGH" ? "pass" : "unknown"} />
              </div>
              <div className="panel">
                Lifecycle <Badge value={f.lifecycle} />
              </div>
            </div>
            <section className="panel" aria-labelledby="prio-h">
              <h2 id="prio-h">Priority factors</h2>
              <p className="mono">
                {f.priority.formula} ({f.priority.version})
              </p>
              <table>
                <tbody>
                  {Object.entries(factors).map(([k, v]) => (
                    <tr key={k}>
                      <th>{k}</th>
                      <td>
                        {v.min === v.max ? v.min : `${v.min}–${v.max}`} {v.known ? "" : <Badge value="interval (data missing)" kind="unknown" />}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </section>
            <section className="panel" aria-labelledby="ev-h">
              <h2 id="ev-h">Evidence</h2>
              <p>
                Resource <span className="mono">{f.resource_key}</span>
              </p>
              <p>Reason code {f.reason_code}</p>
              <p className="muted">
                Source {String(ev["source"] ?? "")} · observed {fmtTime(String(ev["observed_at"] ?? ""))} · fields{" "}
                {Array.isArray(ev["field_paths"]) ? (ev["field_paths"] as string[]).join(", ") : ""}
              </p>
              <pre className="diff">{JSON.stringify({ values: ev["values"], details: ev["details"], expected: ev["expected"] }, null, 2)}</pre>
              <p>
                <strong>Recommendation:</strong> {f.recommendation}
              </p>
            </section>
            {f.remediation_template_id ? (
              <section className="panel" aria-labelledby="rem-h">
                <h2 id="rem-h">Remediation in code</h2>
                <p className="muted">
                  Produces a minimal, validated diff in an authorized repository. Nothing is applied to the cloud and nothing is merged. Publication
                  needs a separate explicit approval.
                </p>
                <div className="row">
                  <label>
                    Repository
                    <select value={repo || repos[0] || ""} onChange={(e) => setRepo(e.target.value)} aria-label="repository">
                      {repos.length === 0 ? <option value="">none configured</option> : repos.map((r) => <option key={r}>{r}</option>)}
                    </select>
                  </label>
                  <label>
                    Base commit SHA
                    <input value={sha} onChange={(e) => setSha(e.target.value.trim())} pattern="[0-9a-f]{40}" size={44} aria-label="base commit" />
                  </label>
                  <button className="primary" disabled={!sha || repos.length === 0} onClick={() => propose(f.remediation_template_id ?? "")}>
                    Propose {f.remediation_template_id}
                  </button>
                </div>
                {proposal ? (
                  <p role="status">
                    Proposal <Link href={`/proposals/${proposal.id}`}>{proposal.id}</Link>{" "}
                    {proposal.state === "DRAFT" || proposal.state === "VALIDATING"
                      ? "queued for validation."
                      : `already ${proposal.state}: nothing was reset.`}
                  </p>
                ) : null}
                {error ? <ErrorBox error={error} /> : null}
              </section>
            ) : null}
          </>
        );
      }}
    </StateView>
  );
}
