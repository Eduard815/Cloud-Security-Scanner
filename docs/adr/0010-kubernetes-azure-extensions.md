# ADR-0010: Kubernetes (E1) and Azure (E2) as read-only collectors behind the same pipeline

Status: accepted (E1/E2, 2026-12-14)

## Context

SPEC §2 defines two extensions after V: E1 (Kubernetes collector, own rules, kind lab, investigation through MCP)
and E2 (bounded Azure inventory, 8–10 rules). Both add a stack dependency, which needs an ADR first (CONTRIBUTING.md).
There is no Azure subscription yet; the project must stay complete and verifiable without one.

## Decision

- **One pipeline.** Both providers emit `domain.RawRecord`s into the existing normalizer, the embedded OPA engine,
  the graph, scoring and storage. No provider gets its own evaluation path. Policies live in
  `policies/kubernetes` and `policies/azure`, share `policies/lib`, and follow the AWS rule contract
  (METADATA, `fields`, KNOWN-before-deciding, four fixtures).
- **Kubernetes: `k8s.io/client-go` v0.37.4** (with `k8s.io/api`, `k8s.io/apimachinery` of the same release).
  One mapper turns typed objects into records; it serves both the live collector and the YAML manifest importer,
  so offline and live results are produced by the same code. The live collector only calls `list` (and `get` on the
  allowed namespaces) on an explicit allow list of resources; it never requests Secrets, ConfigMaps, logs, exec,
  attach, port-forward or proxy. Namespaces come from an allow list in the source scope. The lab ships a
  least-privilege ServiceAccount (RoleBindings per allowed namespace, one ClusterRoleBinding for cluster-scoped
  RBAC objects only).
- **Azure: `azidentity` v1.15.0, `azcore`, `armresourcegraph` v0.10.0.** Inventory comes from Azure Resource Graph
  (read-only by construction; the scanner identity needs only Reader) for three types: Storage Accounts, NSGs and
  VM metadata (plus NICs to resolve public IPs). Scope is an allow list of subscription ids and, optionally,
  resource groups (validated names, never interpolated unchecked into KQL).
- **Offline first.** The Azure DEMO input is a recorded *Resource Graph response* (rows shaped as ARM returns them),
  generated deterministically by `lab/generate/make_azure_fixture.py`, and run through the same mapper as live
  collection. The Kubernetes offline input is plain YAML manifests. Without a subscription Azure stays
  `LIVE_NOT_VALIDATED`; the Kubernetes collector is validated live only on a local kind cluster.
- **API defaults are documented, not guessed.** Where Kubernetes or ARM define a default for an absent field
  (for example `allowPrivilegeEscalation` defaults to true, `allowSharedKeyAccess: null` is equivalent to true),
  the value is recorded as *derived* and the finding's confidence drops to MEDIUM. Where nothing is defined
  (for example `allowBlobPublicAccess: null` on old accounts, rules of an aggregated ClusterRole in a manifest),
  the field is UNKNOWN.
- **Kubernetes Goat runs without running.** Its manifests are labelled before the first scan; in kind they are
  created in namespaces with a `pods: 0` ResourceQuota, so the API server holds the specs the collector reads,
  but no deliberately vulnerable container starts and no image is pulled.

## Consequences

- `go.mod` grows by the client-go and Azure SDK trees; both are pinned and covered by govulncheck in CI.
- The database `sources.provider` constraint and the OpenAPI enums gain `kubernetes` and `azure` (migration 00002).
- Kubescape is used only as a comparison baseline on the same manifests (`benchmarks/mapping.csv`), never as the
  scanner.
- Azure live collection, multi-subscription aggregation and AKS-specific checks are out of scope until a sandbox
  subscription exists.
