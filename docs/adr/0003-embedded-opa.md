# ADR-0003: OPA embedded, no separate service, no user-supplied rules

Status: accepted (M0, 2026-12-08)

## Context

Policy-as-code with Rego is required; a separate OPA server would add a network hop and an attack surface, and user-uploaded rules would allow arbitrary logic.

## Decision

Rules are embedded (`policies/embed.go`), hashed into a bundle version, and each rule is compiled once into a `PreparedEvalQuery`. Capabilities remove `http.send`, `net.lookup_ip_addr`, `opa.runtime`, `time.now_ns`, `rand.intn`, `uuid.rfc4122` and `trace`; `AllowNet` is empty. Every evaluation has a deadline and an input size limit; an undefined, conflicting or malformed result is ERROR.

## Consequences

Deterministic evaluation; rules change only with a new build. `opa test` runs in-process from `go test ./internal/policy`.
