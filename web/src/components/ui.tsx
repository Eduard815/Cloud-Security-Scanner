"use client";

import Link from "next/link";
import type { ReactNode } from "react";
import type { ApiError, Loadable } from "@/lib/api";

export function Badge({ value, kind }: { value: string; kind?: string }) {
  const cls = `badge badge-${(kind ?? value).toLowerCase().replace(/[^a-z_]/g, "")}`;
  return (
    <span className={cls} aria-label={`${kind ?? "status"} ${value}`}>
      {value}
    </span>
  );
}

export function Range({ min, max }: { min: number; max: number }) {
  return <span title={min === max ? "exact" : "interval: some inputs are unknown"}>{min === max ? min : `${min}–${max}`}</span>;
}

export function ErrorBox({ error }: { error: ApiError }) {
  return (
    <div role="alert" className="panel error">
      <strong>{error.code}</strong>: {error.message}
      {error.requestId ? <div className="muted">request id {error.requestId}</div> : null}
      {error.retryable ? <div className="muted">This can be retried.</div> : null}
    </div>
  );
}

// StateView renders the empty, loading, error and loaded states uniformly.
export function StateView<T>({ q, empty, children }: { q: Loadable<T>; empty?: (d: T) => boolean; children: (d: T) => ReactNode }) {
  if (q.error) return <ErrorBox error={q.error} />;
  if (q.loading && q.data === undefined) return <p aria-busy="true">Loading…</p>;
  if (q.data === undefined) return null;
  if (empty && empty(q.data)) return <p className="muted">Nothing here yet.</p>;
  return <>{children(q.data)}</>;
}

export function Partial({ status }: { status?: string }) {
  if (status !== "PARTIAL") return null;
  return (
    <div role="status" className="panel warn">
      PARTIAL scan: some collectors could not read everything. Unread areas are <strong>unknown</strong>, not safe, and findings there are not closed.
    </div>
  );
}

export function Disclaimer() {
  return (
    <div role="note" className="panel info">
      Potential path, not demonstrated access. Each step is derived from configuration evidence and labelled OBSERVED, INFERRED or UNKNOWN.
    </div>
  );
}

export function ScanLinks({ id }: { id: string }) {
  return (
    <nav aria-label="scan views" className="tabs">
      <Link href={`/scans/${id}`}>Findings &amp; coverage</Link>
      <Link href={`/scans/${id}/inventory`}>Inventory</Link>
      <Link href={`/graph/${id}`}>Graph</Link>
      <Link href={`/paths/${id}`}>Potential paths</Link>
    </nav>
  );
}

export function fmtTime(s?: string | null) {
  if (!s) return "—";
  return new Date(s).toISOString().replace("T", " ").slice(0, 19) + " UTC";
}
