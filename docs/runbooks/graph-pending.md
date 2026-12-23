# Runbook: Graf în așteptare (GRAPH_PENDING / ERROR)

Symptoms: scan COMPLETED/PARTIAL but `graph_state` PENDING or ERROR; potential paths page shows GRAPH_PENDING.

Findings, coverage and exports do not depend on the graph and stay available.

1. `SELECT state, attempt, last_error FROM jobs WHERE kind='graph' AND ref_id='<snapshot_id>';`
2. With Neo4j (profile `graph`): check `docker compose ps neo4j` and the worker log for `GRAPH_PROJECTION_FAILED`. The projection is idempotent; a retried job rebuilds it. A count mismatch keeps the projection out of READY on purpose.
3. Without Neo4j the in-memory projection is used; an ERROR there usually means a deadline: check `path_analysis_duration_seconds`.
4. After fixing, the job retries automatically (up to 5 attempts with backoff). To force a rebuild, queue a new scan.
