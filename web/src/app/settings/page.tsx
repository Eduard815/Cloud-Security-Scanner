"use client";

import { useApi, type Page, type Scan, type Schemas } from "@/lib/api";
import { Badge, StateView } from "@/components/ui";

export default function Settings() {
  const settings = useApi<Schemas["Settings"]>("/settings");
  const catalog = useApi<Schemas["Catalog"]>("/catalog");
  const scans = useApi<Page<Scan>>("/scans?limit=10");
  return (
    <>
      <h1>Reports &amp; settings</h1>
      <h2>Sanitized exports</h2>
      <StateView q={scans} empty={(d) => d.items.length === 0}>
        {(d) => (
          <table>
            <tbody>
              {d.items
                .filter((s) => s.snapshot_id)
                .map((s) => (
                  <tr key={s.id}>
                    <td className="mono">{s.id}</td>
                    <td>
                      <Badge value={s.status} />
                    </td>
                    <td>
                      <a href={`/api/v1/scans/${s.id}/export?format=json`}>JSON</a> · <a href={`/api/v1/scans/${s.id}/export?format=csv`}>CSV</a>
                    </td>
                  </tr>
                ))}
            </tbody>
          </table>
        )}
      </StateView>
      <h2>Settings and integrations</h2>
      <StateView q={settings}>
        {(s) => (
          <div className="panel">
            <p>Retention: {s.retention_days} days · policy bundle {s.policy_bundle} · baseline {s.baseline}</p>
            <pre className="diff">{JSON.stringify(s.integrations, null, 2)}</pre>
          </div>
        )}
      </StateView>
      <h2>Rule catalog</h2>
      <StateView q={catalog}>
        {(c) => (
          <>
            <p className="muted">{c.note}</p>
            <table>
              <thead>
                <tr>
                  <th>ID</th>
                  <th>Level</th>
                  <th>Severity</th>
                  <th>Types</th>
                  <th>Title</th>
                </tr>
              </thead>
              <tbody>
                {c.policies.map((p) => (
                  <tr key={p.policy_id}>
                    <td>{p.policy_id}</td>
                    <td>{p.level}</td>
                    <td>
                      <Badge value={p.severity} />
                    </td>
                    <td className="mono">{p.applicable_types.join(", ")}</td>
                    <td>
                      {p.title} {p.coverage_rule ? <Badge value="coverage" kind="unknown" /> : null}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </>
        )}
      </StateView>
    </>
  );
}
