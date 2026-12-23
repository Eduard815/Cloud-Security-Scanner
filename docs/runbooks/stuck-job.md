# Runbook: Job blocat (scan stuck in a phase)

Symptoms: a scan stays in COLLECTING/NORMALIZING/EVALUATING; `queue_depth` grows; no `job done` log lines.

1. Find the job: `SELECT id, kind, state, attempt, lease_owner, lease_until, heartbeat_at, last_error FROM jobs WHERE ref_id = '<scan_id>';`
2. If `lease_until` is in the future and `heartbeat_at` is recent, the worker is alive: check its logs (`docker compose logs worker`) for the collector or region it is waiting on. Every job has a deadline (`deadline_s`, 600 s for scans); it will fail or retry by itself.
3. If `heartbeat_at` is old, the worker died: nothing to do. When the lease expires the next worker reclaims the job with a new attempt and a new fencing token; the old worker can no longer write.
4. To stop it: `POST /api/v1/scans/{id}/cancel`. A queued job is cancelled immediately; a running one stops at the next phase boundary and publishes nothing.
5. Never edit `jobs.fencing_token` or `snapshots.state` by hand. Published snapshots are immutable (database trigger).
