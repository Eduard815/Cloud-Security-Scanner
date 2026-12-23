# MCP server (read-only) for AI agents

`cmd/mcp` speaks MCP over stdio (Go SDK `github.com/modelcontextprotocol/go-sdk` v1.9.1).
stdout carries the protocol; logs go to stderr.

## Tools

| Tool | Input | Returns |
|---|---|---|
| `list_findings` | `resource_key` | active findings with severity, priority, confidence and redacted evidence |
| `get_potential_paths` | `resource_key` | potential paths through the resource, each relation with its state and evidence reference, plus the disclaimer |
| `get_resource_exposure` | `resource_key` | `yes` / `no_evidence` / `unknown`, the EXPOSED_TO relations and the states of the exposure fields |
| `get_config_changes` | `resource_key` | field changes between the last two complete scans (`insufficient_history` otherwise) |
| `get_coverage` | `scope` (collector prefix, optional) | coverage entries; PARTIAL/DENIED/ERROR are unknown areas |

Every answer names the snapshot it used and sets `partial: true` when no complete snapshot exists.
A workspace usually holds several sources (AWS, Terraform, Kubernetes, Azure): a question about a resource is answered
from the snapshots of the source that owns it (the source of the most recent snapshot holding the key);
`get_config_changes` compares the last two complete snapshots of that source; `get_coverage` with a scope such as
`aws.`, `k8s.` or `azure.` uses the latest snapshot of that provider.

Resource keys are `provider:scope:region:type:native_id`, for example
`kubernetes:cspm-scanner@cspm-lab:default:k8s.workload:Deployment/poor-registry-deployment` (region = namespace,
`global` for cluster-scoped objects) or `azure:<subscription>:<location>:azure.compute.vm:<lower-cased ARM id>`.
All tools are annotated read-only; there is no write tool.

## Running it for an agent

With the Compose stack (the server joins the `backend` network; the token and the database password come from `.env`):

```
docker compose -f infra/compose/docker-compose.yml --profile mcp run --rm -T mcp
```

Or directly, against a reachable database:

```
export CSPM_DATABASE_URL=postgres://cspm:...@127.0.0.1:5432/cspm?sslmode=disable
export CSPM_MCP_TOKEN=...   # the token registered with role "mcp" (CSPM_MCP_TOKEN in infra/compose/.env)
go run ./cmd/mcp
```

Client configuration (generic MCP client JSON):

```json
{
  "mcpServers": {
    "cspm": {
      "command": "/path/to/cspm-mcp",
      "env": {"CSPM_DATABASE_URL": "postgres://...", "CSPM_MCP_TOKEN": "..."}
    }
  }
}
```

Without a valid `mcp` token every call returns `unauthenticated`. Calls are rate-limited (5/s, burst 10), limited to 64 KiB, redacted and written to the audit log (`mcp.<tool>`).

## A documented investigation (E1)

`scripts/mcpinvestigate` is a fixed playbook acting as an MCP client (Go SDK, `CommandTransport` over stdio): it starts
the server through Compose and asks, about one Kubernetes workload, what an incident responder asks first — coverage,
active findings, configuration changes, exposure, potential paths, the namespace's isolation — and writes the transcript.
Run on the kind lab after a change between two scans: [investigations/2026-12-15-kind-lab-poor-registry.md](investigations/2026-12-15-kind-lab-poor-registry.md).
Any MCP client can use the server the same way.
