# Cloud Security Scanner

A defensive, local-first CSPM: it reads an AWS account (read-only) and Terraform plans, evaluates
security rules written as code (OPA/Rego), correlates results in a graph, shows **potential** paths to
sensitive data with confidence levels and choke points, detects drift between applied Terraform and the
live configuration, proposes validated code remediations as draft pull requests, and exposes read-only
answers to AI agents over MCP. Two extensions use the same pipeline: **Kubernetes** (E1:
YAML manifests and a live, list/get-only collector, validated on a local kind cluster with Kubernetes Goat)
and **Azure** (E2: Resource Graph inventory, offline; no subscription yet). A coverage extension (C1) brings the
catalog to **88 rules** over 16 AWS collectors, Kubernetes and six Azure types, and IAM relations are decided by an
**IAM policy evaluator** that applies AWS's documented decision logic (identity, boundary, resource, SCP/RCP,
conditions), three-valued (ADR-0011). Rules are compared with **labels their author did not write**: Kubescape's
and Checkov's own test cases, and TerraGoat against the Checkov CLI.

Go · AWS SDK v2 · client-go · Azure SDK · Terraform plan JSON · OPA/Rego (embedded) · PostgreSQL · Neo4j · Next.js · MCP · Docker

> Every number below comes from a file in `benchmarks/results/` (seed, hardware and versions inside).
> Hardware for all measurements: Intel64 Family 6 Model 186 laptop CPU, 16 logical CPUs, 16 GB RAM, Windows 11, go1.26.12.

## Results

| What | Result | Evidence |
|---|---|---|
| Rule catalog | 88 rules: 30 AWS/Terraform (20 MVP + 10 V), 10 Kubernetes (E1), 10 Azure (E2), 38 coverage extension C1 (27 AWS, 6 Kubernetes, 5 Azure); each with 4 contract fixtures (fail, pass, unknown, not applicable); Rego coverage 92.6% | `policies/`, `go test ./internal/policy` |
| Kubescape's own rule test cases (labels not written by the cspm author), 15 controls | 174 labelled objects: agreement 157/174 (TP 104, FP 6, FN 11); every disagreement classified (9 definition, 6 not modelled, 2 cspm stricter) | `benchmarks/results/kubescape-testcases.md` |
| Checkov's own test cases (labels not written by the cspm author), 37 checks, planned offline | 228 labelled resources, 180 evaluated by the equivalent rule: agreement 145/180 (TP 64, FP 6, FN 29); every disagreement classified (harness limits, invalid fixtures, definitions, documented defaults, deliberate UNKNOWN…) | `benchmarks/results/checkov-testcases.md` |
| TerraGoat, labelled before the first run, same labels for both tools | cspm 22/25, Checkov CLI 3.4.15 13/25 (cspm on a static plan: planning TerraGoat needs an AWS account) | `benchmarks/results/terragoat-v2.md` |
| Frozen labelled set (132 cases) | 130/130 status agreement on non-coverage cases (TP 44, FP 0, FN 0); 2/2 coverage cases | `benchmarks/results/eval-set-v1.md` |
| Labelled potential-path graphs (16) | 17/17 labelled paths found with the labelled confidence, 0 unlabelled paths, correct choke points 16/16 | `benchmarks/results/paths-golden.json` |
| Labelled drift pairs | 15/15 pairs give the labelled states (order, defaults, rename, replacement, partial import, cross-region, unconfirmed baseline, ambiguity…) | `internal/drift/drift_test.go` |
| 5,000 synthetic resources, end to end (88 rules, IAM evaluator) | median 632 ms (max 660 ms over 5 runs), peak heap 201 MiB; bounded subgraph of 200 nodes in 7.3 ms | `benchmarks/results/perf-seed42.md` |
| 20,000 synthetic resources, end to end | median 2.18 s, peak heap 474 MiB | `benchmarks/results/perf-seed42.md` |
| E1 frozen set (44 Kubernetes cases) and E2 frozen set (33 Azure cases) | 44/44 and 33/33 status agreement (TP 20 and 13, FP 0, FN 0); since the rule review, 14 Kubernetes v1 cases are stale (rules at version 2) | `benchmarks/results/eval-set-k8s-v1.md`, `eval-set-azure-v1.md` |
| Later set versions, labelled before their first run | AWS v3 238/238 (240 cases), Kubernetes v3 84/84, Azure v2 53/53 | `benchmarks/results/eval-set-v3.md`, `eval-set-k8s-v3.md`, `eval-set-azure-v2.md` |
| Kubernetes Goat, 76 verdicts labelled before the first run | manifests offline: 76/76; **live kind cluster** (scanner identity with list/get only): 76/76 | `benchmarks/results/goat-labels-offline.md`, `goat-labels-live.md` |
| Kubescape v4.0.21 on the same 11 Goat files, equivalent controls only | 63 comparable verdicts: cspm 63/63, Kubescape 62/63 (it passes a Role with `resources: ["*"]`); 2 labels without a Kubescape result, 2 rules N/C | `benchmarks/results/goat-kubescape.md` |
| Investigation through MCP (E1) | a scripted client, over stdio, finds the two NEW findings and the changed fields of a workload patched between two live scans | `docs/investigations/2026-12-15-kind-lab-poor-registry.md` |

How to read the evaluation: the frozen set was labelled by an independent Python oracle **before** the
first run, but the oracle and the rules share an author and the same rule text. The agreement measures
consistency with the specification, not detection quality on real configurations (see
`benchmarks/README.md`). Against a **real** `terraform plan` of the lab code (terraform 1.17.3, offline), the
scanner gives the same 61 results as on the synthetic plan except one, by design: a trust policy that is known
only after apply is UNKNOWN, never guessed (`internal/scan/realplan_test.go`). The Kubernetes Goat labels were
written from Goat's own manifests, but by the author of the rules; Kubescape is the independent reference there.
The test cases of Kubescape and Checkov are the independent labels: small synthetic configurations written by those
projects, so agreement on them speaks to rule logic, not to real-world precision. Prowler is not compared (it needs a
live account).

## Screenshots

Taken from the running stack by `tests/e2e/demo/screenshots.ts`, following the main flow: plan scan, finding, coverage, paths, drift, remediation.

| | |
|---|---|
| ![Plan scan](docs/screenshots/01-plan-scan.png) | ![Finding with priority factors](docs/screenshots/02-finding.png) |
| ![PARTIAL scan and coverage](docs/screenshots/03-partial-coverage.png) | ![Potential paths and choke points](docs/screenshots/04-paths.png) |
| ![Drift with a confirmed baseline](docs/screenshots/05-drift.png) | ![Validated remediation](docs/screenshots/06-remediation.png) |
| ![Live scan of the kind lab (E1)](docs/screenshots/08-kubernetes-live.png) | ![Kubernetes finding with evidence](docs/screenshots/09-kubernetes-finding.png) |
| ![Azure DEMO subscription (E2)](docs/screenshots/10-azure-demo.png) | ![Overview](docs/screenshots/07-overview.png) |

Release notes: [v1.0](docs/release-v1.0.md), [E1 Kubernetes and E2 Azure](docs/release-e1-e2.md),
[IAM evaluator, coverage C1, independent evaluation](docs/release-c1.md).

## What is verified and what is not

| Area | Status |
|---|---|
| Unit, contract, Rego (35 Rego tests, coverage 92.6%), IAM evaluator, golden, real-plan comparison, drift, remediation, GitHub client (HTTP test server), MCP (in-memory transport), API layer, Kubernetes collector (client-go fake clientset), Azure collector (real Azure SDK against a local TLS test server) | run: `go test -race ./...` passes (39 packages, 142 test functions; 2026-12-16) |
| UI | `npm run typecheck`, `npm run lint`, `npm run build` pass; Playwright E2E 9/9 pass (2026-12-16) against the Compose stack: every page renders, DEMO scan, drift (confirmed and unconfirmed baseline), both remediation templates VALIDATED and approved on the lab repository, a failed proposal shown as such, a Kubernetes manifest import and the Azure DEMO subscription |
| PostgreSQL and Neo4j integration (Testcontainers), Compose stack | run: 10/10 integration tests pass (remediation with real Terraform, injection payloads, scan list contract, Kubernetes and Azure sources in one workspace); stack starts healthy with and without the Neo4j profile; backup/restore checked on a scratch database |
| Live Kubernetes (E1) | run on a local kind cluster (Kubernetes v1.32.2) with Kubernetes Goat created under a `pods: 0` quota: `go test -tags live` 2/2 (collection complete, Secrets/ConfigMaps Forbidden, unbound namespace DENIED), live scan = offline scan on all 76 labels, persisted scans through the worker on the `kind` network |
| Live Azure (E2) | implemented, tested through the real SDK against a local test server and on a recorded Resource Graph DEMO; **LIVE_NOT_VALIDATED** (no subscription) |
| Remediation validation | `terraform fmt -check`, `terraform validate` and re-evaluation on fresh plans before and after the patch, in a restricted runner (providers only from a local mirror): both templates `VALIDATED` in the CLI, the integration test and the stack |
| Live AWS | implemented and tested on typed SDK fixtures and against **Moto 5.2.7**, an open-source AWS emulator in a container (production SDK factory, real endpoints redirected only by the test transport): all 16 collectors COMPLETE, 22 + 27 expected verdicts on seeded resources, bucket policies applied by the IAM evaluator; **LIVE_NOT_VALIDATED** — an emulator is not AWS, and no sandbox account exists |
| GitHub App publication | tested against an emulated API only; **unverified** on github.com |
| CI, release, Trivy, SBOM, signatures | workflows in `.github/workflows`; **not part of the evidence here**: every result in this file was produced locally, before the first publication (GitHub runs are in the Actions tab) |
| Clean checkout | V reproduced on 2026-12-14 from a clean copy of the repository files (doctor, unit, lint, build, Compose on fresh volumes, E2E 7/7, integration 9/9); E1/E2 verified in the working tree (lint, govulncheck, gitleaks, unit, integration 10/10, E2E 9/9); on 2026-12-21 a fresh git checkout passed the unit tests, the generated-artifact checks and gitleaks |
| Demo video | not produced; real screenshots above instead |

Details, commands and blockers: [PROGRESS.md](PROGRESS.md) and [TEST_MATRIX.md](TEST_MATRIX.md).

## Quickstart offline (no cloud, no Docker; Go 1.26)

```
go run ./cmd/cspm doctor
go run ./cmd/cspm scan --fixture lab/fixtures/terraform/golden-web.plan.json --workspace lab/golden-web --format summary
go run ./cmd/cspm scan --fixture lab/fixtures/aws/demo-account.json --format summary
go run ./cmd/cspm drift --baseline-plan lab/fixtures/terraform/golden-web.plan.json --observed lab/fixtures/aws/demo-account.json --workspace lab/golden-web --confirmed-commit 4f9d2c1a7b
go run ./cmd/cspm remediate propose --plan lab/fixtures/terraform/golden-web.plan.json --dir lab/terraform/offline-only/golden-web --finding aws_s3_bucket.customer_data:S3-01 --workspace lab/golden-web --replan lab/fixtures/terraform/golden-web-remediated.plan.json
go run ./cmd/cspm eval
go run ./cmd/cspm paths
go run ./cmd/cspm scan --manifests internal/collect/k8s/testdata/manifests --format summary        # Kubernetes YAML (E1)
go run ./cmd/cspm scan --fixture lab/fixtures/azure/demo-subscription.json --format summary          # Azure DEMO (E2)
go run ./cmd/cspm eval --set lab/expected/eval-set-k8s-v1.json
go run ./cmd/cspm eval --set lab/expected/eval-set-azure-v1.json
go run ./cmd/cspm eval --set lab/expected/eval-set-v3.json                                           # AWS incl. C1
go run ./cmd/cspm eval --set lab/expected/eval-set-k8s-v3.json
go run ./cmd/cspm eval --set lab/expected/eval-set-azure-v2.json
```

The independent comparisons (Kubescape and Checkov test cases, TerraGoat) need their pinned sources:
`python scripts/fetch_lab_tools.py regolibrary checkov-tests terragoat checkov`, then `make independent`.

What you will see: 15 findings and 5 UNKNOWN coverage gaps on the plan (2 of them: a Lambda function whose
permissions and URL the plan does not contain), 4 potential paths (MEDIUM,
through `web-role`, the top choke point), a PARTIAL demo scan where unread IAM data stays unknown, one
drift on `block_public_acls`, and a two-line Terraform diff whose re-evaluation passes. The Kubernetes manifests
show a privileged container, a NodePort service and a namespace without a default-deny policy (a Helm template and
a Secret in the same directory are reported as unparsable and skipped, never read); the Azure DEMO shows 19 findings,
3 UNKNOWN gaps (a property never set on an old account, a VM whose NIC is outside the scope, an old SQL server
without a minimum TLS version) and MEDIUM confidence wherever a rule relied on a documented API default.

### Kubernetes lab (E1, local kind cluster)

```
python scripts/fetch_lab_tools.py          # kind v0.27.0, Kubescape v4.0.21, Kubernetes Goat @723a0db (verified)
python scripts/kind_lab.py up              # cluster cspm-lab, pods=0 quota, Goat objects, list/get-only scanner identity
go run ./cmd/cspm scan --kube-context cspm-scanner@cspm-lab --kubeconfig .tools/kube/cspm-scanner.kubeconfig --namespaces default,secure-middleware,big-monolith,kube-system --format summary
go run ./cmd/cspm labels --labels lab/external/kubernetes-goat/labels-v2.json --root .tools/external/kubernetes-goat --strict
python scripts/kind_lab.py down
```

No Goat container ever starts and no Goat image is pulled: every Goat namespace gets a `pods: 0` ResourceQuota before
Goat's manifests are applied, so the API server holds the specs the scanner reads and nothing else. The scanner's
ServiceAccount can only `list`/`get` the resources the collector needs (`kubectl auth can-i` is checked by the script);
its token stays in `.tools/kube/` (git-ignored). To scan the cluster from the stack, add
`-f infra/compose/docker-compose.kind.yml` to the Compose command: the worker joins the `kind` network with that
token, and a `kubernetes`/`LIVE` source (context `cspm-scanner@cspm-lab`) can be created from the onboarding page.

## Full stack (Docker)

```
go run ./cmd/cspm bootstrap --dir infra/compose      # random secrets in infra/compose/.env (gitignored)
docker compose -f infra/compose/docker-compose.yml up -d --build --wait
docker compose -f infra/compose/docker-compose.yml --profile demo run --rm seed-demo
```

UI on http://127.0.0.1:3000 (sign in with `CSPM_OPERATOR_TOKEN` from `infra/compose/.env`), API on
http://127.0.0.1:8080, Grafana on http://127.0.0.1:3001, Prometheus on http://127.0.0.1:9095. Add
`--profile graph` and set `CSPM_NEO4J_URL=neo4j://neo4j:7687` in `.env` to project into Neo4j. Every port is
bound to loopback.

Remediation proposals need a clone of the Terraform repository inside the worker: put it under
`infra/compose/repos/` (mounted at `/repos`; `CSPM_REPOS_DIR` picks another host directory) and set
`CSPM_ALLOWED_REPOS=owner/name` and `CSPM_REPOS=owner/name=/repos/<dir>` in `.env`. The worker only checks out a
temporary worktree at the base commit, with the clone's hooks disabled; it never pushes, and a draft PR needs the
GitHub App and a separate approval. On Linux the clone must be writable by the worker's uid 10001 (`git worktree add`
writes into `.git`). For the lab: `python lab/generate/make_lab_repo.py` creates `infra/compose/repos/golden-web`
(one deterministic commit, `590c10a…`) for `lab/golden-web`.

Terraform validation of proposals needs a provider mirror: `python scripts/fetch_terraform.py` downloads terraform
1.17.3 and hashicorp/aws 5.80.0 from releases.hashicorp.com, checks them against HashiCorp's SHA256SUMS and lays out
`.tools/tf-mirror`; set `CSPM_TF_MIRROR_DIR` to its absolute path. The worker image carries terraform; providers come
only from the mirror (mounted read-only), so the runner never downloads anything. Without a mirror, validate and
re-evaluation are SKIPPED and proposals end `INCOMPLETE`.

E2E: `cd web && CSPM_E2E_TOKEN=<operator token> npx playwright test` (add `CSPM_E2E_CHANNEL=msedge` to use an
installed Edge instead of downloading Playwright's Chromium). It signs in once and covers every page, the DEMO scan,
drift and, when the lab repository above is configured, remediation (otherwise those tests report themselves skipped);
`CSPM_E2E_EXPECT_VALIDATED=1` requires VALIDATED proposals (stack with a provider mirror). README screenshots:
`npx playwright test -c playwright.screenshots.config.ts`.
Integration tests: `go test -tags integration ./tests/integration/...` (on Docker Desktop for Windows set
`TESTCONTAINERS_RYUK_DISABLED=true`). AWS collector against the Moto emulator: `go test -tags emulator -v ./tests/emulator/`. Live Kubernetes tests: `CSPM_LIVE_KUBECONFIG=<abs path>/.tools/kube/cspm-scanner.kubeconfig
go test -tags live -run Kubernetes ./tests/integration/`. The read-only MCP server for agents:
`docker compose -f infra/compose/docker-compose.yml --profile mcp run --rm -T mcp` (stdio). `make` targets (doctor,
bootstrap, up, down, migrate, lint, test, test-integration, test-e2e, scan-demo, bench, terraform-mirror, lab-repo,
real-plan, lab-tools, kind-up, kind-down, goat-labels, eval-ext, test-emulator) wrap the same commands.

## Architecture

```
 CLI / UI Next.js ──► API REST (Go) ──► PostgreSQL: jobs, snapshots, findings, audit
                                             ▲
                                             │  lease + fencing token
                                        Worker (Go)
             ┌───────────────┬──────────────┼────────────────┐
             ▼               ▼              ▼                ▼
      Terraform import   AWS collector   OPA / Rego      Drift and remediation
      (plan JSON)        (read-only)     (embedded)      (validated diff → draft PR)
      K8s manifests      K8s collector
      Azure DEMO rows    Azure Resource Graph (read-only)
             └───────────────┴──────┬───────┘
                                    ▼
                     Canonical findings (PostgreSQL)
                                    │  graph outbox
                                    ▼
                     Neo4j or in-memory projection ──► potential paths + choke points
                                    │
                                    ▼
          Read-only MCP server ──► MCP clients (AI agents)
```

- Results have five states: PASS, FAIL, UNKNOWN, NOT_APPLICABLE, ERROR. Every attribute carries a field state (KNOWN, UNKNOWN, REDACTED, NOT_APPLICABLE, ERROR); absent never means false; what could not be read is never considered safe.
- Snapshots are staged per attempt and published atomically; published rows are immutable (database triggers). A PARTIAL scan never resolves findings.
- Priority `P = min(100, 15S + 10E + 8C + 4G)`; missing inputs give an interval, never zero. Fingerprints, lifecycle (NEW, PERSISTING, RESOLVED, NOT_REASSESSED) and evidence per finding.
- Potential paths use only EXPOSED_TO, RUNS_AS, MAY_ASSUME and POLICY_GRANTS, each labelled OBSERVED, INFERRED or UNKNOWN; at most 5 relations, 200 visited nodes, 3 s; a path is never presented as effective access.

- Kubernetes and Azure records go through the same normalizer, engine, graph and store (ADR-0010). Where the API documents a default for an unset field (`allowPrivilegeEscalation`, `allowSharedKeyAccess`, `minimumTlsVersion`), the rule says it used the default and the finding is MEDIUM confidence; where nothing is documented, the field is UNKNOWN.
- In a workspace with several sources, the MCP tools answer about a resource from the snapshots of its own source.
- POLICY_GRANTS and MAY_ASSUME come from the IAM evaluator (ADR-0011): an explicit deny anywhere removes the relation,
  a condition on request context (source IP, MFA, TLS) makes it UNKNOWN, an attached boundary that was not read makes it
  UNKNOWN; SCPs/RCPs are evaluated when they are supplied in the baseline (`organization_policies`).

Decisions: [docs/adr](docs/adr). API: [api/openapi.yaml](api/openapi.yaml). AWS permissions: [docs/aws-coverage.md](docs/aws-coverage.md).
Threat model: [docs/threat-model.md](docs/threat-model.md). Lab: [docs/lab-guide.md](docs/lab-guide.md). MCP: [docs/mcp.md](docs/mcp.md).
Runbooks: [docs/runbooks](docs/runbooks). Limits: [LIMITATIONS.md](LIMITATIONS.md). Security: [SECURITY.md](SECURITY.md). Contributing: [CONTRIBUTING.md](CONTRIBUTING.md).

## Repository layout

```
cmd/            api, worker, cspm (CLI), mcp
internal/       domain, normalize, redact, collect/{aws,terraform,fixture,k8s,azure}, policy, scan, graph, paths, score,
                drift, remediate, github, mcpserver, service, store, worker, api, auth, telemetry, config, evalset, labgen
policies/       lib/, aws/ (57 rules), kubernetes/ (16), azure/ (15), catalog/ (catalog.json, default baseline), tests/
web/            Next.js UI (App Router, TypeScript strict, Cytoscape.js, client types generated from OpenAPI)
api/            openapi.yaml
migrations/     goose SQL migrations
lab/            fixtures/{aws,azure,terraform,...}, expected/, generate/, external/kubernetes-goat (labels), kubernetes/ (kind lab), terraform/
benchmarks/     mapping.csv, results/, comparison harnesses (Kubescape and Checkov test cases, TerraGoat, Goat vs Kubescape)
tests/          integration/ (Testcontainers, live AWS smoke, live Kubernetes), emulator/ (AWS collector on Moto), e2e/ (Playwright)
scripts/        fetch_terraform.py, fetch_lab_tools.py, kind_lab.py, mcpinvestigate/ (scripted MCP client)
infra/          compose/ (Compose, Prometheus, Grafana), docker/
docs/           adr/, runbooks/, investigations/, aws-coverage.md, threat-model.md, lab-guide.md, mcp.md
```

## What it does not do

No changes to the cloud or the cluster, no merge, no reading of bucket contents, Kubernetes Secrets or
ConfigMaps, container environments, logs or workloads, no `exec`, no scanning of foreign accounts. A potential path is not effective access or demonstrated exploitation and
contains no attack steps. No CIS certification is claimed.

## License

MIT, see [LICENSE](LICENSE).
