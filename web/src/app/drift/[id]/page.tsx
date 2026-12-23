"use client";

import { useParams } from "next/navigation";
import { useState } from "react";
import { useApi, type DriftComparison } from "@/lib/api";
import { Badge, StateView } from "@/components/ui";

export default function DriftResult() {
  const { id } = useParams<{ id: string }>();
  const q = useApi<DriftComparison>(`/drift/comparisons/${id}`, 3000);
  const [onlySecurity, setOnlySecurity] = useState(true);
  return (
    <>
      <h1>Drift comparison</h1>
      <StateView q={q}>
        {(d) => (
          <>
            <p>
              Status <Badge value={d.status} /> · mode <Badge value={d.mode || "pending"} kind={d.mode === "DRIFT" ? "pass" : "unknown"} />
              {d.error_code ? <span role="alert"> {d.error_code}</span> : null}
            </p>
            {d.mode === "INTENT_VS_LIVE" ? (
              <p className="panel warn">The baseline is not confirmed as applied: differences show intent versus live, not drift.</p>
            ) : null}
            <label style={{ flexDirection: "row", alignItems: "center" }}>
              <input type="checkbox" checked={onlySecurity} onChange={(e) => setOnlySecurity(e.target.checked)} /> security-relevant fields only
            </label>
            <table>
              <thead>
                <tr>
                  <th>Terraform address</th>
                  <th>Live resource</th>
                  <th>Field</th>
                  <th>State</th>
                  <th>Baseline</th>
                  <th>Observed</th>
                  <th>DRIFT-01</th>
                </tr>
              </thead>
              <tbody>
                {d.diffs
                  .filter((x) => !onlySecurity || x.security_relevant || !x.field_path)
                  .map((x, i) => {
                    const row = x as typeof x & { baseline_value?: unknown; observed_value?: unknown; reason?: string };
                    return (
                      <tr key={i}>
                        <td className="mono">{x.tf_address}</td>
                        <td className="mono">{x.live_key}</td>
                        <td className="mono">{x.field_path}</td>
                        <td>
                          <Badge value={x.state} />
                          {row.reason ? <div className="muted">{row.reason}</div> : null}
                        </td>
                        <td className="mono">{row.baseline_value === undefined ? "" : JSON.stringify(row.baseline_value)}</td>
                        <td className="mono">{row.observed_value === undefined ? "" : JSON.stringify(row.observed_value)}</td>
                        <td>{x.drift_rule_status ? <Badge value={x.drift_rule_status} /> : null}</td>
                      </tr>
                    );
                  })}
              </tbody>
            </table>
          </>
        )}
      </StateView>
    </>
  );
}
