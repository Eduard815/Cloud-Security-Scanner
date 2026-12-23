# Security policy

## Reporting

Report vulnerabilities privately to the repository owner (GitHub private vulnerability reporting once the
repository is published). Do not open public issues for security problems. Do not test against accounts
you do not own.

## Design commitments

- Read-only towards the cloud: the collector's client interfaces contain only Describe/Get/List operations (docs/aws-coverage.md). No bucket contents, secrets, logs or workloads are read.
- Read-only towards Kubernetes (E1): the collector only `list`s an explicit set of resources and `get`s the allowed namespaces; it never requests Secrets, ConfigMaps, logs, exec, attach, port-forward or proxy (unit-tested on the request log), and the lab identity is refused those by RBAC (live test). Manifest imports skip Secret and ConfigMap documents before decoding them. Azure (E2) inventory comes from Resource Graph with projected columns only; the identity needs Reader.
- No credentials in the API or UI. The worker uses the default AWS credential chain (SSO/CLI profile or a temporary role). Tokens are stored as SHA-256 hashes; the GitHub App key is read from a file mounted by the secret store.
- Local-first: API, UI, metrics, PostgreSQL and Neo4j listen on loopback by default; remote listening requires `CSPM_ALLOW_REMOTE=true` and authentication is always required.
- Remediation only as draft pull requests after explicit approval bound to the patch hash and base commit; never merge, never apply, never force push.
- The MCP server is read-only, authenticated with a dedicated token, rate-limited, size-limited, redacted and audited.
- Audited actions: login, source creation, imports, scans, cancellations, exports, drift requests, proposals, approvals, publications, MCP calls.

Threat model and controls: [docs/threat-model.md](docs/threat-model.md).

## Supply chain

gitleaks (pre-commit and CI), `go vet`, golangci-lint with gosec, govulncheck, `npm audit`, Trivy (fails on critical),
SBOM with Syft and keyless cosign signatures on release, versions pinned in lockfiles and image tags (no `latest`).
The Compose stack never pulls its own `cspm/*` images: `pull_policy: never` makes Compose build a missing
image from the checkout, where by default it would first try a registry and could run a same-named image.
Terraform and the AWS provider used by the remediation runner are pinned and checked against HashiCorp's
SHA256SUMS (`scripts/fetch_terraform.py`, worker Dockerfile); the runner installs providers only from that
local mirror and never downloads at run time. The signatures of the SHA256SUMS files are not verified yet.
The E1 lab tools (kind v0.27.0, Kubescape v4.0.21) are checked against their release checksum files and
Kubernetes Goat is fetched at a pinned commit (`scripts/fetch_lab_tools.py`); cosign signatures are not verified.
Kubernetes Goat never runs: a `pods: 0` quota is created in its namespaces before its manifests are applied.

Known gaps (tracked in PROGRESS.md): GitHub Actions are pinned to release tags rather than commit SHAs
(except `trivy-action`, pinned to a SHA); the image scan, SBOM and signing run only in the GitHub workflows, with no local result.
