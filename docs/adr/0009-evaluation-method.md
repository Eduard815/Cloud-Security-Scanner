# ADR-0009: Evaluation with a frozen labelled set and public vulnerable environments labelled before running

Status: accepted (M0, 2026-12-08)

## Context

Precision/recall numbers are meaningless if labels are tuned after seeing scanner output.

## Decision

`lab/expected/eval-set-v1.json` (132 cases) is produced by an independent Python oracle written from the rule text, hashed (`.sha256`) and frozen before the first run; `internal/evalset` refuses a modified set. Development fixtures (`policies/tests/fixtures`) are separate. Metrics follow SPEC §17 (UNKNOWN/ERROR on an expected FAIL count as FN; coverage rules excluded). Public vulnerable environments (TerraGoat as a plan only; Kubernetes Goat in E1) are labelled from their source before running. Baselines (Prowler, Checkov, Kubescape) are compared only on equivalent controls and the same input.

## Consequences

The oracle and the rules share an author and the rule text, so agreement on the frozen set measures consistency with the specification, not real-world detection quality; this is stated next to every number.
