# Performance benchmark (2026-12-16T01:07:24Z)

Hardware: Intel64 Family 6 Model 186 Stepping 2, GenuineIntel, 16 logical CPUs; windows/amd64; go1.26.12.
Generator seed 42; 1 warm-up run + 5 measured runs per size; policy bundle bundle-e0dd0f2ade8b.
Path limits: 5 relations, 200 visited nodes, deadline 3s.
Note: In-memory projection and path analysis (Neo4j not used). p95 with 5 runs equals the maximum.

| resources | evaluations | relations | paths | phase | median ms | p95 ms | max ms |
|---|---|---|---|---|---|---|---|
| 1000 | 3200 | 911 | 0 | ingest_normalize | 44.0 | 48.3 | 48.3 |
| | | | | rules | 60.3 | 69.5 | 69.5 |
| | | | | graph_projection | 8.7 | 9.5 | 9.5 |
| | | | | subgraph_200 | 1.1 | 1.1 | 1.1 |
| | | | | paths | 0.0 | 0.0 | 0.0 |
| | | | | total_pipeline | 121.3 | 128.9 | 128.9 |
| 5000 | 16000 | 4510 | 5 | ingest_normalize | 258.2 | 267.0 | 267.0 |
| | | | | rules | 278.6 | 300.1 | 300.1 |
| | | | | graph_projection | 42.7 | 46.6 | 46.6 |
| | | | | subgraph_200 | 7.3 | 8.5 | 8.5 |
| | | | | paths | 0.0 | 0.8 | 0.8 |
| | | | | total_pipeline | 632.0 | 659.7 | 659.7 |
| 20000 | 64000 | 18112 | 21 | ingest_normalize | 844.8 | 909.2 | 909.2 |
| | | | | rules | 1058.8 | 1129.9 | 1129.9 |
| | | | | graph_projection | 197.2 | 206.5 | 206.5 |
| | | | | subgraph_200 | 38.6 | 39.5 | 39.5 |
| | | | | paths | 1.9 | 2.1 | 2.1 |
| | | | | total_pipeline | 2180.8 | 2312.5 | 2312.5 |

| resources | peak heap MiB | peak process memory (Go Sys) MiB |
|---|---|---|
| 1000 | 99 | 138 |
| 5000 | 201 | 278 |
| 20000 | 474 | 664 |
