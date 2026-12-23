# Runbook: Lease expirat (lease lost)

Log line: `job abandoned: lease lost` or `lease lost; stopping job`.

Meaning: the worker could not renew its lease in time (GC pause, network to PostgreSQL, laptop sleep) and another worker claimed the job. This is the fencing mechanism working: the old attempt's writes fail with `LEASE_LOST` and its staging snapshot is discarded by the new attempt.

Action: none for a single occurrence. If frequent: check PostgreSQL latency, raise the lease (worker `Lease`, default 30 s, heartbeat every lease/3) or lower `CSPM_WORKER_SLOTS`. `max_attempts` (3 for scans) bounds retries; after that the scan is FAILED with `MAX_ATTEMPTS`.
