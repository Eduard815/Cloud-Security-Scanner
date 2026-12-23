# ADR-0006: Stable versions pinned in lockfiles and images; no `latest`

Status: accepted (M0, 2026-12-08)

## Context

Reproducible builds and supply-chain review need fixed inputs.

## Decision

`go.mod`/`go.sum` and `web/package-lock.json` pin dependencies; container images use explicit tags (verified against the registry when written): `golang:1.26.12-bookworm`, `node:24.15.0-alpine3.22`, `postgres:17.12-alpine`, `neo4j:5.26.35-community`, `prom/prometheus:v3.5.5`, `grafana/grafana:12.2.10`, `debian:bookworm-20261123-slim`, `gcr.io/distroless/static-debian12:nonroot`; for tests only, `motoserver/moto:5.2.7` (AWS emulator, 2026-12-15). The remediation runner pins Terraform 1.17.3 (1.9.8 until 2026-12-23) and `hashicorp/aws` 5.80.0, both checked against HashiCorp's SHA256SUMS. GitHub Actions are pinned to release tags.

## Consequences

Updates are deliberate (Dependabot or manual). Pinning actions to commit SHAs is a recommended next hardening step (see SECURITY.md).
