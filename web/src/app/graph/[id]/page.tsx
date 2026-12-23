"use client";

import { useParams } from "next/navigation";
import { useEffect, useRef, useState } from "react";
import { useApi, type GraphView } from "@/lib/api";
import { Badge, ScanLinks, StateView } from "@/components/ui";

const kindColor: Record<string, string> = {
  ExternalExposure: "#ff8a80", Resource: "#6cb6ff", Identity: "#ce93d8", NetworkControl: "#90a4ae",
  Policy: "#ffcc80", Finding: "#ef5350", DataClassification: "#a5d6a7",
};
const stateStyle: Record<string, { color: string; style: string }> = {
  OBSERVED: { color: "#a5d6a7", style: "solid" }, INFERRED: { color: "#ffcc80", style: "dashed" }, UNKNOWN: { color: "#ff8a80", style: "dotted" },
};

export default function Graph() {
  const { id } = useParams<{ id: string }>();
  const [max, setMax] = useState(120);
  const [center, setCenter] = useState("");
  const q = useApi<GraphView>(`/scans/${id}/graph?max_nodes=${max}${center ? `&center=${encodeURIComponent(center)}` : ""}`);
  const ref = useRef<HTMLDivElement>(null);
  const [tip, setTip] = useState<string>("Select a node or relation to see its evidence.");

  useEffect(() => {
    const g = q.data;
    if (!g || !ref.current) return;
    let destroyed = false;
    let cy: { destroy: () => void } | undefined;
    void import("cytoscape").then(({ default: cytoscape }) => {
      if (destroyed || !ref.current) return;
      const inst = cytoscape({
        container: ref.current,
        elements: [
          ...g.nodes.map((n) => ({ data: { id: n.key, label: n.name.slice(0, 40), kind: n.kind, type: n.type, cls: n.classification ?? "" } })),
          ...g.relations.map((r, i) => ({ data: { id: `e${i}`, source: r.from_key, target: r.to_key, kind: r.kind, state: r.state, ev: r.evidence_ref } })),
        ],
        style: [
          { selector: "node", style: { label: "data(label)", color: "#e8edf2", "font-size": 9, "background-color": (e: { data: (k: string) => string }) => kindColor[e.data("kind")] ?? "#888", width: 18, height: 18 } },
          { selector: "node[cls = 'sensitive']", style: { "border-width": 3, "border-color": "#ffd54f" } },
          {
            selector: "edge",
            style: {
              width: 1.5, "curve-style": "bezier", "target-arrow-shape": "triangle", "font-size": 7, label: "data(kind)", color: "#9fb0c0",
              "line-color": (e: { data: (k: string) => string }) => stateStyle[e.data("state")]?.color ?? "#888",
              "target-arrow-color": (e: { data: (k: string) => string }) => stateStyle[e.data("state")]?.color ?? "#888",
              "line-style": (e: { data: (k: string) => string }) => (stateStyle[e.data("state")]?.style ?? "solid") as "solid" | "dashed" | "dotted",
            },
          },
        ],
        layout: { name: "cose", animate: false },
      });
      inst.on("tap", "node", (e) => setTip(`${e.target.data("kind")} ${e.target.data("type")}: ${e.target.id()}`));
      inst.on("tap", "edge", (e) => setTip(`${e.target.data("kind")} (${e.target.data("state")}) evidence: ${e.target.data("ev")}`));
      cy = inst;
    });
    return () => {
      destroyed = true;
      cy?.destroy();
    };
  }, [q.data]);

  return (
    <>
      <h1>Graph</h1>
      <ScanLinks id={id} />
      <form className="row" onSubmit={(e) => e.preventDefault()}>
        <label>
          Max nodes
          <input type="number" min={10} max={500} value={max} onChange={(e) => setMax(Number(e.target.value))} />
        </label>
        <label>
          Center on resource key
          <input value={center} onChange={(e) => setCenter(e.target.value)} size={50} />
        </label>
      </form>
      <div className="legend muted" aria-label="legend">
        {Object.entries(stateStyle).map(([k, v]) => (
          <span key={k} style={{ color: v.color }}>
            ── {k} ({v.style})
          </span>
        ))}
        <span>yellow border = sensitive data</span>
      </div>
      <StateView q={q}>
        {(g) => (
          <>
            {g.graph_state !== "READY" ? (
              <p role="status">
                Projection state <Badge value={g.graph_state} /> — findings remain available; potential paths appear once the projection is READY.
              </p>
            ) : null}
            {g.truncated ? <p className="muted">Subgraph truncated to {max} nodes.</p> : null}
            <div id="graph" ref={ref} role="img" aria-label={`graph with ${g.nodes.length} nodes and ${g.relations.length} relations`} />
            <p role="status" className="panel">
              {tip}
            </p>
          </>
        )}
      </StateView>
    </>
  );
}
