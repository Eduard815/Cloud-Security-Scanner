# Threat model

Scope: the local stack (UI, API, worker, PostgreSQL, Neo4j, MCP server), its inputs
(Terraform plans, AWS read-only API responses, HCL of the lab repository; for the extensions, Kubernetes
manifests and API objects, Azure Resource Graph rows) and its outputs (findings, exports, draft pull requests,
MCP answers).

## Assets

- Cloud credentials of the operator (never handled by the API; only the worker's default SDK chain).
- Configuration data of the scanned account (sensitive: it maps weaknesses).
- The lab repository and the GitHub App private key.
- Tokens: operator/viewer API tokens, MCP token, GitHub installation tokens, the Kubernetes scanner ServiceAccount token (`.tools/kube`, git-ignored, mounted read-only into the worker by the kind override), Azure credentials from azidentity's chain (never stored).

## Trust boundaries

1. Browser → UI → API (same-origin proxy; loopback by default).
2. API/MCP → service layer → PostgreSQL (workspace scope on every query).
3. Worker → AWS APIs (official endpoints, read-only operations).
4. Worker → git worktree / terraform runner (untrusted HCL and plan content).
5. API → GitHub (draft PR only, allowed repositories only).
6. MCP clients (agents) → MCP server (stdio, dedicated token).
7. Worker → Kubernetes API server (kubeconfig context from an allow list `CSPM_KUBE_CONTEXTS`; list/get only) and → Azure Resource Graph (Reader).

## Threats and controls (SPEC §14)

| Threat | Control | Where | Tested by |
|---|---|---|---|
| Credential leakage | No keys in API/UI; temporary roles; allow-listed attributes; secret pattern masking in strings, logs (slog ReplaceAttr), exports and MCP | `internal/redact`, `internal/normalize`, `internal/telemetry` | redact tests, canary tests (import, scan, CLI, export) |
| Cross-workspace access | Every query filters by `workspace_id`; IDs validated | `internal/store` | `TestWorkspaceIsolation` (integration) |
| Hostile plan import | 25 MiB limit, token-level depth check, resource/module caps, strict decode, format major check, no execution, body never logged | `internal/collect/terraform/plan.go` | `TestDecodeRejectsHostileInput`, API 413 test |
| SSRF | Collector uses SDK endpoints only (no endpoint override accepted); GitHub host fixed; no user-supplied URLs | `collect/aws/clients.go`, `github/app.go` | code review; no API field accepts hosts |
| SQL / Cypher injection | Parameterized queries; Cypher labels and relation types from allow lists; hop bound validated integer | `internal/store`, `graph/neo4j.go`, `paths/neo4j.go` | store helper tests, integration |
| Malicious Rego / policy abuse | Embedded bundle only; no network/time/random built-ins; deadline and input limits | `internal/policy` | `TestRuleUsingHTTPSendDoesNotCompile`, deadline/input tests |
| Remediation runner abuse | Allowed repositories; git worktree at the authorized SHA; only `*.tf` of the target module; protected blocks unchanged; path traversal refused; terraform with cleared environment, fake static credentials and timeout, providers only from a read-only local mirror (never downloaded), placeholders only for sensitive inputs; git with hooks and fsmonitor disabled, host git configuration ignored, ownership check lifted only for the configured clone; non-root container without Docker socket | `internal/remediate`, `internal/service`, `infra/docker/worker.Dockerfile` | remediate tests (guards, traversal, protected blocks); worktree test (hook not run, with positive control) |
| Unauthorized PR | Explicit confirmation, approval bound to patch hash and base SHA with expiry, re-check before publishing, allow list, no force push, no workflow files | `remediate.CheckPublish`, `github/app.go` | remediate lifecycle test, GitHub client tests |
| MCP abuse | Read-only tools, dedicated token, workspace scope, rate limit, 64 KiB limit, redaction, audit | `internal/mcpserver` | MCP contract tests |
| Browser attacks | HttpOnly SameSite=Strict session, CSRF double submit for cookie writes, strict CORS, CSP/frame/nosniff headers, rate-limited login | `internal/api`, `internal/auth`, `web/next.config.ts` | API tests (CSRF, CORS, rate limit, headers) |
| Supply chain | gitleaks (pre-commit + CI), govulncheck, golangci-lint (gosec), npm audit, Trivy (critical threshold), SBOM (Syft), cosign signatures, pinned versions; Compose never pulls the `cspm/*` images, it builds them from the checkout (`pull_policy: never`) | `.github/workflows`, `infra/compose` | gitleaks, govulncheck, golangci-lint and npm audit run locally; Trivy, SBOM and cosign only in the GitHub workflows; Compose pull policy checked locally |
| Data exposure | Loopback-only listeners by default, retention 30 days, sanitized export (CSV formula neutralization), immutable snapshots | `config.CheckListen`, `store.PurgeOlderThan`, triggers | config test, integration (immutability) |
| Misleading results | Five states; UNKNOWN never a finding; PARTIAL never closes findings; drift only with confirmed baseline; paths with evidence states and disclaimer; documented API defaults marked (MEDIUM confidence) and never silent; MCP answers from the snapshots of the resource's own source | `scan`, `drift`, `paths`, `service/read.go` | golden tests, drift pairs, partial-scan test, `TestKubernetesAndAzureSourcesEndToEnd` |
| Kubernetes secrets and workload data (E1) | Collector requests an allow list of resources only (no Secrets, ConfigMaps, logs, exec, proxy); mapper copies allow-listed fields only (no env, args, volumes, annotations except `cspm.io/*` and `owner`); manifest import skips Secret/ConfigMap documents before decoding; least-privilege lab identity; namespaces from an allow list; kube contexts from a worker allow list | `internal/collect/k8s`, `lab/kubernetes/scanner-rbac.yaml`, `cmd/worker` | `TestCollectorReadsOnlyAllowListedResources`, `TestManifestsNeverCarrySecretsEnvOrArgs`, live `TestLiveKubernetesReadOnlyCollection` (Secrets Forbidden), E2E export check |
| Hostile manifests (E1) | Size, file and document limits; no symlinks followed; typed decoding into allow-listed kinds; unparsable documents reported, never guessed | `internal/collect/k8s/manifests.go` | `TestManifestLimits`, `TestManifestsCoverage` |
| KQL injection (E2) | Resource Graph has no parameters: resource group names validated against a strict pattern before entering the filter; subscriptions must be GUIDs; projected columns only | `internal/collect/azure/collector.go` | `TestScopeAndKQL` |
| Running vulnerable workloads (E1 lab) | Kubernetes Goat created in kind with a `pods: 0` quota per namespace before its manifests; API server on 127.0.0.1, no port mappings; the script fails if any pod runs outside kube-system | `scripts/kind_lab.py` | `kind_lab.py verify` |

## Residual risks

- The scanner is not an IAM evaluator: conditions, boundaries, SCP/RCP and session policies can make a potential path impossible or a PASS too optimistic.
- A compromised host running the worker has the operator's read-only cloud session; keep sessions short and the role minimal.
- GitHub Actions are pinned to tags, not commit SHAs.
- The Kubernetes collector receives whole objects (including environment values of Pods and Deployments) in memory during a list call, as any list/get reader does; a compromised worker could read them. The lab ServiceAccount token is valid for 24 h.
