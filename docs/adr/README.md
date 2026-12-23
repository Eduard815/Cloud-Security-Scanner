# Architecture decision records

- [ADR-0001: Modular monolith in Go with two processes; job queue in PostgreSQL](0001-modular-monolith-postgres-queue.md)
- [ADR-0002: PostgreSQL is the source of truth; Neo4j is a regenerable projection](0002-postgres-source-of-truth-neo4j-projection.md)
- [ADR-0003: OPA embedded, no separate service, no user-supplied rules](0003-embedded-opa.md)
- [ADR-0004: AWS single account and an allow list of regions; multi-cloud after V](0004-aws-single-account-allowed-regions.md)
- [ADR-0005: Remediation only in code, through a reviewed pull request](0005-remediation-code-only.md)
- [ADR-0006: Stable versions pinned in lockfiles and images; no `latest`](0006-pinned-versions.md)
- [ADR-0007: Potential paths are a defensive analysis with explicit evidence states](0007-potential-paths-defensive.md)
- [ADR-0008: The MCP server is read-only, goes through the service layer, redacts and audits](0008-mcp-read-only.md)
- [ADR-0009: Evaluation with a frozen labelled set and public vulnerable environments labelled before running](0009-evaluation-method.md)
- [ADR-0010: Kubernetes (E1) and Azure (E2) as read-only collectors behind the same pipeline](0010-kubernetes-azure-extensions.md)
- [ADR-0011: IAM policy evaluator, coverage extension C1 and independent evaluation](0011-iam-evaluator-coverage-independent-evaluation.md)

A change of stack requires a new ADR first (SPEC §2).
