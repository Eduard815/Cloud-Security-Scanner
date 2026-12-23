# ADR-0008: The MCP server is read-only, goes through the service layer, redacts and audits

Status: accepted (M0, 2026-12-08)

## Context

AI agents that investigate incidents need context from the scanner without being able to change it or exfiltrate secrets.

## Decision

Five tools only (`list_findings`, `get_potential_paths`, `get_resource_exposure`, `get_config_changes`, `get_coverage`), all annotated read-only, over stdio. A dedicated token with role `mcp` scoped to one workspace is required (an invalid token makes every call fail). Calls use the latest complete snapshot and flag PARTIAL data, are rate-limited, size-limited (64 KiB), redacted (secret patterns masked everywhere) and audited.

## Consequences

API tokens with role `mcp` cannot use the REST API, and vice versa operator sessions are not MCP principals.
