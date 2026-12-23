# ADR-0007: Potential paths are a defensive analysis with explicit evidence states

Status: accepted (M0, 2026-12-08)

## Context

Attack-path features can overstate risk (presenting text as effective access) or become offensive tooling.

## Decision

Paths go from a virtual ExternalExposure node to resources classified sensitive, using only EXPOSED_TO, RUNS_AS, MAY_ASSUME and POLICY_GRANTS, at most 5 relations, 200 visited nodes and 3 s (configurable; truncation is reported). Every relation is OBSERVED, INFERRED or UNKNOWN with an evidence reference; POLICY_GRANTS is never OBSERVED; confidence is the weakest relation and IAM paths never exceed MEDIUM. Responses carry a disclaimer and contain no exploitation steps, commands or credentials.

## Consequences

The scanner reports configuration indicators and missing data, not an IAM evaluation (boundaries, SCP/RCP, session policies and most conditions are not evaluated).
