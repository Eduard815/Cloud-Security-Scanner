"use client";

import { useParams } from "next/navigation";
import { useState } from "react";
import { post, useApi, ApiError, type Schemas } from "@/lib/api";
import { Badge, ErrorBox, StateView, fmtTime } from "@/components/ui";

type Doc = {
  title?: string; diff?: string; patch_hash?: string; base_sha?: string; repository?: string; impact?: string; manual_only?: boolean;
  recommendation?: string; validation?: { name: string; status: string; detail?: string }[]; approval_expires_at?: string; pr_ref?: string;
  error_code?: string; error_message?: string;
};

function Diff({ text }: { text: string }) {
  return (
    <pre className="diff" aria-label="unified diff">
      {text.split("\n").map((l, i) => (
        <div key={i} className={l.startsWith("+") && !l.startsWith("+++") ? "add" : l.startsWith("-") && !l.startsWith("---") ? "del" : ""}>
          {l}
        </div>
      ))}
    </pre>
  );
}

export default function Proposal() {
  const { id } = useParams<{ id: string }>();
  const q = useApi<Schemas["ProposalView"]>(`/proposals/${id}`, 4000);
  const [ack, setAck] = useState(false);
  const [confirm, setConfirm] = useState(false);
  const [error, setError] = useState<ApiError>();

  async function approve(doc: Doc) {
    setError(undefined);
    try {
      await post(`/proposals/${id}/approve`, { patch_hash: doc.patch_hash, acknowledge_incomplete: ack });
      q.reload();
    } catch (e) {
      setError(e as ApiError);
    }
  }
  async function publish(doc: Doc) {
    setError(undefined);
    try {
      await post(`/proposals/${id}/publish`, { confirm, patch_hash: doc.patch_hash, base_sha: doc.base_sha });
      q.reload();
    } catch (e) {
      setError(e as ApiError);
    }
  }

  return (
    <StateView q={q}>
      {(v) => {
        const doc = v.proposal as Doc;
        return (
          <>
            <h1>Remediation proposal {id}</h1>
            <p>
              State <Badge value={v.state} /> · repository <span className="mono">{doc.repository}</span> · base <span className="mono">{doc.base_sha}</span>
            </p>
            {doc.manual_only ? <p className="panel warn">Manual recommendation only: {doc.recommendation}</p> : null}
            {v.state === "FAILED" ? (
              <p className="panel warn" role="alert">
                No patch could be produced: <span className="mono">{doc.error_code}</span> {doc.error_message}
              </p>
            ) : null}
            <section className="panel">
              <h2>{doc.title}</h2>
              <p>
                <strong>Impact:</strong> {doc.impact}
              </p>
              <p className="muted">
                Patch hash <span className="mono">{doc.patch_hash || "—"}</span> ·{" "}
                <a href={`/api/v1/proposals/${id}/diff`}>download diff</a>
              </p>
              {doc.diff ? (
                <Diff text={doc.diff} />
              ) : v.state === "FAILED" ? null : (
                <p className="muted">No patch yet (validation pending or manual-only).</p>
              )}
            </section>
            <section className="panel">
              <h2>Validation</h2>
              <table>
                <tbody>
                  {(doc.validation ?? []).map((s) => (
                    <tr key={s.name}>
                      <th>{s.name}</th>
                      <td>
                        <Badge value={s.status} kind={s.status === "SKIPPED" ? "unknown" : s.status} />
                      </td>
                      <td className="muted">{s.detail}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {v.state === "INCOMPLETE" ? (
                <p className="panel warn">VALIDATION_INCOMPLETE: some checks could not run in this environment (see SKIPPED steps).</p>
              ) : null}
            </section>
            <section className="panel">
              <h2>Approval and publication</h2>
              {v.state === "VALIDATED" || v.state === "INCOMPLETE" ? (
                <div className="row">
                  {v.state === "INCOMPLETE" ? (
                    <label style={{ flexDirection: "row", alignItems: "center" }}>
                      <input type="checkbox" checked={ack} onChange={(e) => setAck(e.target.checked)} /> I reviewed the diff and accept that validation is
                      incomplete
                    </label>
                  ) : null}
                  <button className="primary" disabled={v.state === "INCOMPLETE" && !ack} onClick={() => approve(doc)}>
                    Approve this patch hash
                  </button>
                </div>
              ) : null}
              {v.state === "APPROVED" ? (
                <div className="row">
                  <span className="muted">Approval expires {fmtTime(doc.approval_expires_at)}. Publishing re-checks the base commit and the patch hash.</span>
                  <label style={{ flexDirection: "row", alignItems: "center" }}>
                    <input type="checkbox" checked={confirm} onChange={(e) => setConfirm(e.target.checked)} /> Open a draft pull request (no merge)
                  </label>
                  <button className="primary" disabled={!confirm} onClick={() => publish(doc)}>
                    Publish draft PR
                  </button>
                </div>
              ) : null}
              {doc.pr_ref ? (
                <p>
                  Draft PR: <a href={doc.pr_ref} rel="noreferrer noopener" target="_blank">{doc.pr_ref}</a>
                </p>
              ) : null}
            </section>
            {error ? <ErrorBox error={error} /> : null}
          </>
        );
      }}
    </StateView>
  );
}
