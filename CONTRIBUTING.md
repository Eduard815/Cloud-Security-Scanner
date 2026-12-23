# Contributing

Conventions for changes to this repository. `SPEC.md` is the source of truth for scope, architecture, data
contracts, security boundaries, milestones and acceptance criteria; work proceeds one milestone at a time, and a
milestone gate is claimed only with evidence in `PROGRESS.md` and `TEST_MATRIX.md`.

## Ground rules

- Never report a test, live cloud call, benchmark, PR or deployment as successful without having run it and kept
  the evidence. If access or hardware is missing, the acceptance item stays blocked.
- Only owned, explicitly authorized sandbox resources; offline fixtures by default. Never deploy insecure examples,
  read cloud secrets or object contents, apply Terraform, merge PRs or change cloud permissions automatically.
- Potential attack paths are a defensive, evidence-based feature: every relation is OBSERVED, INFERRED or UNKNOWN,
  a path is never presented as effective access or proven exploitability, and no exploitation steps are generated.
- The MCP server is read-only. Unknown and partial data are reported as such.
- Prowler, Checkov and Kubescape are comparison baselines, never the core scanner. No mocks in place of real
  functionality, and no service added only to enlarge the stack.

## Code

- Go: errors wrapped with context; `context.Context` on every I/O; no global mutable state; SQL and Cypher only
  parameterized (labels and relation types from allow lists); user-visible errors only through `redact.SafeError`.
- Every module depends on Go interfaces (`Collector`, `Normalizer`, `PolicyEngine`, `GraphProjector`, `PathAnalyzer`,
  `DriftEngine`, `Remediator` contracts in SPEC §4), never on internal HTTP calls.
- A stack change requires an ADR first (`docs/adr/`).

## Rules

- A new rule needs: a METADATA annotation (policy_id, version, severity, level, applicable_types), a `fields` list,
  a check that the fields are KNOWN before deciding, four fixtures in `policies/tests/make_fixtures.py`, and a
  regenerated `policies/catalog/catalog.json`. Rules live in `policies/{aws,kubernetes,azure}`; shared helpers in
  `policies/lib`. A change to a rule's logic bumps its `version`.
- A value the API documents as the default of an unset field is either recorded as `derived` by the collector or
  flagged `"defaulted": true` in the rule's evidence (both give MEDIUM confidence); a null without a documented
  meaning is UNKNOWN.

## Evaluation data

- Fixtures are generated deterministically from `lab/generate/*.py`; labels are written before running the scanner.
- A frozen evaluation set is never edited: a new version is generated, with an entry in `benchmarks/README.md`.
  Cases labelled for an older rule version are reported as stale.

## Tests

- Tests are labelled honestly: unit tests on fakes say so in their header; integration tests use real
  PostgreSQL/Neo4j; live tests run only with `-tags live` on an owned sandbox; emulator tests (`-tags emulator`)
  are not live validation.
- Before claiming a milestone gate: update `PROGRESS.md` (commands, outputs, limits) and `TEST_MATRIX.md`.
