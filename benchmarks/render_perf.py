"""Render benchmarks/results/perf-*.json as Markdown. Numbers come only from the JSON."""
import json, sys
src = sys.argv[1] if len(sys.argv) > 1 else "benchmarks/results/perf-seed42.json"
r = json.load(open(src, encoding="utf-8"))
out = [f"# Performance benchmark ({r['date']})", "",
       f"Hardware: {r['cpu_model']}, {r['cpus']} logical CPUs; {r['goos']}/{r['goarch']}; {r['go']}.",
       f"Generator seed {r['seed']}; {r['warmup_runs']} warm-up run + {r['runs']} measured runs per size; policy bundle {r['policy_bundle']}.",
       f"Path limits: {r['path_limits']['max_hops']} relations, {r['path_limits']['max_visited']} visited nodes, deadline {r['path_limits']['Deadline'] if 'Deadline' in r['path_limits'] else '3s'}.",
       f"Note: {r['note']}", "",
       "| resources | evaluations | relations | paths | phase | median ms | p95 ms | max ms |", "|---|---|---|---|---|---|---|---|"]
order = ["ingest_normalize", "rules", "graph_projection", "subgraph_200", "paths", "total_pipeline"]
for s in r["results"]:
    for i, ph in enumerate(order):
        p = s["phases"][ph]
        lead = f"| {s['resources']} | {s['evaluations']} | {s['relations']} | {s['paths']}{' (truncated)' if s['paths_truncated'] else ''} |" if i == 0 else "| | | | |"
        out.append(f"{lead} {ph} | {p['median_ms']:.1f} | {p['p95_ms']:.1f} | {p['max_ms']:.1f} |")
out += ["", "| resources | peak heap MiB | peak process memory (Go Sys) MiB |", "|---|---|---|"]
for s in r["results"]:
    out.append(f"| {s['resources']} | {s['peak_heap_mb']:.0f} | {s['peak_sys_mb']:.0f} |")
out.append("")
dst = src.replace(".json", ".md")
open(dst, "w", encoding="utf-8", newline="\n").write("\n".join(out))
print(dst)
