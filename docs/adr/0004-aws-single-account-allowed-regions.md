# ADR-0004: AWS single account and an allow list of regions; multi-cloud after V

Status: accepted (M0, 2026-12-08)

## Context

Scanning foreign accounts must be impossible by construction, and unbounded regions make cost and coverage unclear.

## Decision

A source declares one account id and regions from a static allow list. The worker calls `sts:GetCallerIdentity` and aborts when the account differs. Credentials come only from the default SDK chain (SSO/CLI profile or a temporary role); the API never accepts keys or endpoints. Kubernetes and Azure are extensions E1/E2, after V.

## Consequences

Simple, auditable scope. Organization-wide scanning is out of scope.
