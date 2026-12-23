# Extensions E1 (Kubernetes) and E2 (Azure) — release notes

Scope: the two extensions of SPEC §2, built after V on the same pipeline ([ADR-0010](adr/0010-kubernetes-azure-extensions.md)).
**Not tagged.** Every claim below has a command and its output in
[PROGRESS.md](../PROGRESS.md) and [TEST_MATRIX.md](../TEST_MATRIX.md).

## E1 — Kubernetes

- **Inputs.** YAML manifests (multi-document files, `List`, typed decoding; Secrets and ConfigMaps skipped before
  decoding; Helm templates reported as unparsable) and a live collector on client-go that only `list`s an allow list of
  resources in allow-listed namespaces, plus `get` on those namespaces. One mapper serves both, so a manifest and the
  same object read from the API server give the same record.
- **Rules.** 10 rules on securityContext (privileged, privilege escalation, non-root, host namespaces, capabilities),
  limits, Service exposure, RBAC (wildcards, cluster-admin subjects) and NetworkPolicy (default deny). Where the API
  documents a default for an unset field (`allowPrivilegeEscalation`), the rule says it used it and the finding is
  MEDIUM confidence.
- **Graph.** Services exposed outside the cluster (NodePort, LoadBalancer, external IPs) are INFERRED exposure, passed
  on to the workloads their selector matches; workloads RUN_AS their ServiceAccount; ServiceAccounts are BOUND_TO roles.
- **Lab.** A local kind cluster with Kubernetes Goat created but never running (`pods: 0` quota first), a list/get-only
  scanner identity, and a Compose override that lets the worker read the cluster.
- **Evidence.** Frozen set of 44 labelled cases: 44/44. Kubernetes Goat, 76 verdicts labelled before the first run:
  76/76 on the manifests and 76/76 on the live cluster. Kubescape v4.0.21 on the same files: cspm 63/63, Kubescape
  62/63 on comparable verdicts. Live tests on kind: Secrets and ConfigMaps Forbidden for the scanner identity, an
  unbound namespace reported DENIED. An investigation through the MCP server after a change between two scans:
  [investigations/2026-12-15-kind-lab-poor-registry.md](investigations/2026-12-15-kind-lab-poor-registry.md).

## E2 — Azure

- **Inputs.** Azure Resource Graph through azidentity (Reader is enough): Storage Accounts, NSGs, NICs and VM
  metadata, with projected columns only; scope on up to 10 subscriptions and optional resource groups (validated before
  entering KQL). A DEMO subscription recorded as Resource Graph rows runs through the same mapper.
- **Rules.** 10 rules: anonymous blob access, HTTPS only, minimum TLS, public network access of private accounts,
  Shared Key authorization, SSH/RDP or all ports open to the Internet, public IP on private VMs, Linux password
  authentication, encryption at host. Documented ARM defaults (`allowSharedKeyAccess: null` = true, unset
  `minimumTlsVersion` = TLS 1.0, unset encryption at host = disabled) are recorded as derived (MEDIUM confidence);
  `allowBlobPublicAccess: null` on older accounts has no single documented meaning and is UNKNOWN.
- **Evidence.** Frozen set of 33 labelled cases: 33/33; the real Azure SDK tested against a local TLS server (paging,
  request body, 403 → DENIED); the DEMO subscription in the stack and E2E. **Live: `LIVE_NOT_VALIDATED`** — there is
  no subscription.

## Shared changes

- Migration 00002: `sources.provider` accepts `kubernetes` and `azure`; index on `resources(resource_key)`.
- API: `POST /api/v1/imports/kubernetes` (YAML); onboarding offers Kubernetes manifests, Kubernetes LIVE and Azure DEMO.
- MCP and REST reads about a resource now use the snapshots of the resource's own source (before, the latest snapshot of
  the whole workspace answered, whichever source it came from). The MCP server is a Compose service (`--profile mcp`).
- CLI: `cspm scan --manifests | --kube-context | --azure-subscriptions`, `cspm labels`.
- CI: generated E1/E2 artifacts must be current, both frozen sets are evaluated, and a `kubernetes-lab` job runs the kind
  lab, the live tests and the Goat labels in strict mode (the results quoted here come from local runs of the same steps).

## Not done

- Azure live collection (no subscription), AKS-specific checks, multi-tenant inventory.
- Kubernetes on a managed cluster; admission-time defaults (LimitRange, webhooks); Ingress and Gateway API exposure.
- Performance measurements for Kubernetes and Azure inputs.
