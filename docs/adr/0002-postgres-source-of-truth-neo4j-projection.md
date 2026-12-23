# ADR-0002: PostgreSQL is the source of truth; Neo4j is a regenerable projection

Status: accepted (M0, 2026-12-08)

## Context

Graph queries are natural in Neo4j, but two stores with distributed transactions would make consistency hard to reason about.

## Decision

All snapshots, relations and findings live in PostgreSQL. The graph job (inserted in the publishing transaction, the outbox) rebuilds the projection from PostgreSQL. Neo4j writes use parameterized `MERGE` in batches under a `(snapshot_id, key)` uniqueness constraint; the projection is marked READY only after node and relation counts match. Without Neo4j the same projection is built in memory from PostgreSQL. If Neo4j is down, findings stay available and the graph state is PENDING/ERROR.

## Consequences

No distributed transactions; rebuild is idempotent. Paths are stored back in PostgreSQL. An integration test compares the Cypher analyzer with the in-memory analyzer on every labelled graph.
