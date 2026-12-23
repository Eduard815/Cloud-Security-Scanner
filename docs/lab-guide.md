# Lab guide

## Levels (SPEC §16)

| Level | Content | In this repository |
|---|---|---|
| L0 | Synthetic fixtures with labels, fixed seeds, no cloud | `lab/fixtures/aws/demo-account.json` (DEMO account), `lab/fixtures/azure/demo-subscription.json` (DEMO subscription as Resource Graph rows, E2), `internal/labgen` (synthetic accounts for benchmarks), `lab/fixtures/paths` (16 graphs), `lab/fixtures/drift/pairs.json` (15 pairs), `lab/expected/eval-set-v1.json` (132 cases), `eval-set-k8s-v1.json` (44), `eval-set-azure-v1.json` (33) |
| L1 | Terraform test plans, never applied when risky | `lab/fixtures/terraform/*.plan.json`, HCL in `lab/terraform/offline-only/golden-web` |
| L2 | Owned sandbox account, safe resources only, read-only scanner | `lab/terraform/safe-live` (one private bucket with every protection), live smoke test `tests/integration/aws_live_test.go` |
| L3 | TerraGoat as a plan only; Kubernetes Goat locally (E1) | `lab/external/README.md`: Kubernetes Goat done (labels, offline, live kind, Kubescape); TerraGoat done (labels before the first run, static plan, Checkov CLI on the same code) |

## Intent tags

Rules compare observed configuration with declared intent. Declarations come from tags or from key lists in the baseline (`policies/catalog/baseline.default.json`):

| Tag | Values | Effect |
|---|---|---|
| `cspm:visibility` | `private` / `public` | S3-01, S3-03, EC2-01, RDS-01, AZ-STG-04, AZ-VM-01 apply to private resources; AZ-STG-01 and K8S-07 do not apply to resources declared public; public ones get a manual recommendation, never Block Public Access |
| `cspm:criticality` | `critical` / `high` / `medium` / `low` | S3-04, RDS-04; factor C of the priority (undeclared → interval [0,2]) |
| `cspm:classification` | `sensitive` | destination of potential paths |
| `cspm:require-boundary` | `true` | IAM-02 (also roles under `/workload/`) |
| `owner` (configurable) | any non-empty value | S3-07, EC2-06, IAM-04, RDS-05 |

Kubernetes objects declare the same intent with the annotation or label `cspm.io/visibility`, `cspm.io/criticality`,
`cspm.io/classification` (mapped to the `cspm:*` tags) and the label `owner`; no other label or annotation is copied.
Azure resources use the `cspm:*` tags directly. Kubernetes system namespaces (not evaluated by the workload and
namespace rules) and the subjects approved for cluster-admin are baseline lists (`kubernetes_system_namespaces`,
`kubernetes_admin_subjects`).

## Kubernetes lab (E1)

`python scripts/kind_lab.py up` creates the local cluster `cspm-lab` (kind v0.27.0, Kubernetes v1.32.2, API server on
127.0.0.1, no port mappings), creates the Goat namespaces with a `pods: 0` ResourceQuota, applies the Goat manifests
listed in `lab/external/kubernetes-goat/labels.json`, then the scanner identity from `lab/kubernetes/scanner-rbac.yaml`
(one RoleBinding per lab namespace), writes `.tools/kube/cspm-scanner.kubeconfig` (host) and
`cspm-scanner-internal.kubeconfig` (for the worker on the `kind` network) with a 24 h token, and checks with
`kubectl auth can-i` that Secrets, ConfigMaps, logs, exec and writes are refused. `python scripts/kind_lab.py down`
deletes the cluster. The admin kubeconfig is `.tools/kube/admin.kubeconfig`; `~/.kube/config` is not touched.

## Fixture layout

```
lab/fixtures/aws/            sanitized aws-collection files (records exactly as the collector emits)
lab/fixtures/terraform/      synthetic plans (golden, remediated variant, hostile inputs)
lab/fixtures/paths/          labelled graphs for potential paths
lab/fixtures/drift/          labelled baseline/live pairs
lab/fixtures/remediation/    HCL cases for the remediation templates
lab/expected/                labels (independent of the scanner): terraform golden, paths, frozen evaluation set
lab/generate/                deterministic generators (Python, fixed seeds) for every fixture above
lab/terraform/safe-live/     minimal approved resources for the sandbox
lab/terraform/offline-only/  insecure on purpose; never applied
lab/external/                TerraGoat / Kubernetes Goat labels (written and hashed before the first run)
```

All generators are deterministic: `make fixtures` regenerates every file; CI checks that the committed files are current. Labels are written from the rule text before running the scanner; the frozen evaluation set is hashed (`eval-set-v1.sha256`) and changes only as a new version with a journal entry in `benchmarks/README.md`.

## Producing a real plan (optional, needs Terraform)

```
cd lab/terraform/offline-only/golden-web
terraform init -backend=false
terraform validate
terraform plan -input=false -refresh=false -out=lab.tfplan   # credentials are not validated (provider skip_* flags)
terraform show -json lab.tfplan > lab.plan.json              # do not commit plan or state; never apply
cspm scan --fixture lab.plan.json --workspace lab/golden-web --format summary
```

## Sandbox rules (L2)

Separate account with MFA on root and a budget alert; inventory before and after; manual cleanup; no EC2, RDS or managed Kubernetes for demos; no public access or risky permissions; read-only scanner role (docs/aws-coverage.md). Without an account, work offline and keep LIVE as `LIVE_NOT_VALIDATED`.
