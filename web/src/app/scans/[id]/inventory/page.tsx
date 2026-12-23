"use client";

import { useParams } from "next/navigation";
import { useState } from "react";
import { useApi, type Page, type Resource } from "@/lib/api";
import { Badge, ScanLinks, StateView, fmtTime } from "@/components/ui";

const TYPES = ["", "aws.s3.bucket", "aws.ec2.instance", "aws.ec2.security_group", "aws.ec2.volume", "aws.iam.role", "aws.iam.policy", "aws.rds.instance", "aws.cloudtrail.trail"];

export default function Inventory() {
  const { id } = useParams<{ id: string }>();
  const [type, setType] = useState("");
  const [query, setQuery] = useState("");
  const [cursor, setCursor] = useState("");
  const [open, setOpen] = useState<string>();
  const qs = new URLSearchParams({ limit: "50", ...(type ? { type } : {}), ...(query ? { q: query } : {}), ...(cursor ? { cursor } : {}) });
  const res = useApi<Page<Resource>>(`/scans/${id}/resources?${qs}`);
  return (
    <>
      <h1>Inventory</h1>
      <ScanLinks id={id} />
      <form className="row" onSubmit={(e) => e.preventDefault()}>
        <label>
          Type
          <select value={type} onChange={(e) => (setType(e.target.value), setCursor(""))}>
            {TYPES.map((t) => (
              <option key={t} value={t}>
                {t || "all"}
              </option>
            ))}
          </select>
        </label>
        <label>
          Search
          <input value={query} onChange={(e) => (setQuery(e.target.value), setCursor(""))} placeholder="key or name" aria-label="search resources" />
        </label>
      </form>
      <StateView q={res} empty={(d) => d.items.length === 0}>
        {(d) => (
          <table>
            <thead>
              <tr>
                <th>Resource</th>
                <th>Type</th>
                <th>Region</th>
                <th>Field states</th>
                <th>Provenance</th>
              </tr>
            </thead>
            <tbody>
              {d.items.map((r) => {
                const states = r.field_states as Record<string, string>;
                const notKnown = Object.entries(states).filter(([, v]) => v !== "KNOWN");
                const prov = r.provenance as Record<string, string>;
                return (
                  <tr key={r.resource_key}>
                    <td className="mono">
                      <button onClick={() => setOpen(open === r.resource_key ? undefined : r.resource_key)} aria-expanded={open === r.resource_key}>
                        {r.name}
                      </button>
                      <div>{r.resource_key}</div>
                      {open === r.resource_key ? <pre className="diff">{JSON.stringify({ attributes: r.attributes, field_states: r.field_states, derived: r.derived_fields, terraform: r.terraform }, null, 2)}</pre> : null}
                    </td>
                    <td>{r.type}</td>
                    <td>{r.region}</td>
                    <td>
                      {notKnown.length === 0 ? (
                        <Badge value="all known" kind="pass" />
                      ) : (
                        notKnown.map(([k, v]) => (
                          <div key={k}>
                            <span className="mono">{k}</span> <Badge value={v} />
                          </div>
                        ))
                      )}
                    </td>
                    <td className="muted">
                      {prov["collector"]} · {prov["operation"]} · {fmtTime(prov["observed_at"])}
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
        {res.data?.next_cursor ? <button onClick={() => setCursor(res.data?.next_cursor ?? "")}>Next page</button> : null}
      </div>
    </>
  );
}
