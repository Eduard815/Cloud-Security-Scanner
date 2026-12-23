# ADR-0001: Modular monolith in Go with two processes; job queue in PostgreSQL

Status: accepted (M0, 2026-12-08)

## Context

The scanner needs an API, background collection and evaluation, and retries. Kafka or Redis would add services to operate without solving a problem PostgreSQL cannot solve at this scale (one workspace, tens of thousands of resources).

## Decision

One Go module, two processes: `api` (HTTP, validation, reads) and `worker` (claims jobs). The queue is the `jobs` table: `SELECT ... FOR UPDATE SKIP LOCKED`, a lease (`lease_until`) renewed by heartbeat, and a fencing token from a sequence issued on every claim. Every worker write locks the job row and checks the token, so a worker whose lease expired cannot write after a newer attempt claimed the job. A partial unique index enforces one queued or running scan per source.

## Consequences

No extra infrastructure; transactional enqueue (a scan and its job, a snapshot and its graph job, commit together). Throughput is bounded by PostgreSQL, which is acceptable for the stated scale. Implemented in `internal/store/jobs.go`, `internal/worker`.
