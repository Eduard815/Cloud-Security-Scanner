# Progress

Scope: the complete V level (M0–M5), then the extensions. The SPEC asks for milestone-by-milestone gates;
this log records, for every gate, what was executed with evidence and what is blocked. Nothing below is
claimed without a command that was actually run. Every run below was made locally, **before the first
publication** of the repository; GitHub Actions results are not part of this log.

Environment found (2026-12-08/09): Windows 11 Pro, Go 1.25.4 installed (go.mod toolchain auto-switch to
go1.26.0, then go1.26.12), Node 24.15.0 / npm 11.12.1, git 2.53, gcc 13.2 (Strawberry), kubectl 1.34.
Docker Desktop 4.61 (engine 29.2.1) did not start on 2026-12-08: its backend crashed removing stale AF_UNIX socket files
(`%LOCALAPPDATA%\Docker\run\dockerInference`, `%LOCALAPPDATA%\docker-secrets-engine\engine.sock`) left by an instance
that had been killed (`com.docker.backend.exe.log`). Started from a normal terminal on 2026-12-09, it replaced the stale
sockets itself and ran without error.
Terraform 1.9.8 and hashicorp/aws 5.80.0: downloaded on 2026-12-13 into `.tools/`
(gitignored), checked against HashiCorp's SHA256SUMS (`scripts/fetch_terraform.py`). For E1 (fetched on
2026-12-14: kind, Kubernetes Goat, Kubescape and the client-go/Azure SDK modules): kind v0.27.0 and Kubescape
v4.0.21 checked against their release checksums, Kubernetes Goat fetched at commit `723a0db` (`scripts/fetch_lab_tools.py`);
the kind node image `kindest/node:v1.32.2@sha256:f2263459…` was already on the machine. Not available: OPA CLI
(not needed: OPA is embedded), AWS CLI, Prowler, Trivy and Syft locally (not used),
an AWS sandbox account, an Azure subscription, a GitHub App. Checkov 3.4.15 and TerraGoat were fetched on 2026-12-15
(ADR-0011).

## Pinned versions

Go 1.26.12 (toolchain), OPA v1.23.0, AWS SDK for Go v2 (go.sum), pgx v5.13.0, goose v3.30.2, chi v5.5.0,
hcl/v2 v2.25.0, neo4j-go-driver v5.28.7, MCP Go SDK v1.9.1, prometheus client v1.25.0, testcontainers-go v0.45.0;
Next.js 16.5.1, React 19.3.1, TypeScript 5.9.3, Cytoscape 3.35.0, Playwright 1.65.2, openapi-typescript 7.13.0;
images in ADR-0006 (each tag checked against Docker Hub). Terraform for the lab: 1.9.8 / AWS provider 5.80.0.
E1/E2 (ADR-0010): client-go/api/apimachinery v0.37.4, azidentity v1.15.0, azcore v1.24.0, armresourcegraph v0.10.0,
golang.org/x/net v0.64.0 (raised from v0.62.0 for GO-2026-7051); kind v0.27.0, Kubescape v4.0.21, Kubernetes Goat 723a0db.
AWS emulator for tests: `motoserver/moto:5.2.7` (index digest `sha256:9d6a02f85c40…`, amd64 101 MiB).
ADR-0011 (2026-12-15/16): AWS SDK for Go v2 service clients for KMS, Lambda, DynamoDB, SQS, SNS, ELBv2, ECR, EKS,
GuardDuty, Config and CloudFront (versions in go.sum; aws-sdk-go-v2 core v1.51.0, smithy-go v1.31.0). Comparators,
benchmark only (`scripts/fetch_lab_tools.py`, 2026-12-15): Kubescape regolibrary `63c927ff`, Checkov
repository tests `cff67cf3` (release 3.4.15), TerraGoat `729f8da6`, Checkov CLI 3.4.15 in `.tools/checkov-venv` (Python 3.14).

## M0 — Bootstrap

| Item | Status | Evidence |
|---|---|---|
| SPEC.md (plan converted from the .docx), CONTRIBUTING.md, PROGRESS.md, TEST_MATRIX.md, 9 ADRs | done | files in repo; `docs/adr/` |
| Pinned versions, lockfiles | done | `go.mod`/`go.sum`, `web/package-lock.json`, ADR-0006 |
| gitleaks in pre-commit and CI | done (config); scan run locally: no leaks | `.pre-commit-config.yaml`, `.gitleaks.toml`, `ci.yml` |
| Compose with health checks, profiles core/graph, migrator, demo seed | done | `docker compose up -d --wait`: all services healthy, migrator exit 0; `seed-demo` run |
| API `/healthz`, `/readyz`; CLI skeleton | done | `internal/api`, `cmd/cspm` |
| Minimal tests: PostgreSQL query, Neo4j query | done | integration suite 6/6 on PostgreSQL 17.12 and Neo4j 5.26.35 |
| OPA prepared evaluation, plan fixture import | done | `go test ./internal/policy ./internal/collect/terraform` pass |
| `sts:GetCallerIdentity` | implemented, unit-tested on fakes | live call BLOCKED (no account) |
| Makefile targets | done | `Makefile` (make is not installed on this Windows machine; commands documented in README) |
| **Gate**: `make doctor`, `make test`, `make up` + smoke on clean checkout | pass on a clean tree | 2026-12-14: the repository files copied into an empty directory: doctor, gitleaks, `go test -race ./...`, compose up on fresh volumes, smoke, E2E 7/7, integration 9/9; 2026-12-21: a fresh git checkout passed vet, the unit tests (26 packages), the generated-artifact checks and gitleaks in git mode |

## M1 — Terraform offline and policy engine

| Item | Status | Evidence |
|---|---|---|
| Canonical model, allow-listed import, normalization, field states | done | `internal/domain`, `internal/normalize`, `internal/collect/terraform` |
| Worker with lease, snapshot persistence | done | integration: staged then atomic publish, immutability trigger, lease expiry and fencing |
| 30 rules with 4 fixtures each (M1 asked 12–15) | done | `go test ./internal/policy` (30 subtests), Rego tests |
| `cspm scan --fixture` sanitized JSON | done | `cmd/cspm` tests (reproducible, no canary) |
| Fixtures: unknown, sensitive, invalid, nested modules, golden | done | `lab/fixtures/terraform`, `lab/expected/terraform` |
| Minimal UI: scan, findings, coverage | done (full UI) | `npm run build` pass |
| **Gate**: persistent report; expected cases verified automatically; canary absent; deterministic rerun; cancel/timeout leave no false final snapshot | pass | `TestGoldenTerraformPlan`, `TestRerunIsDeterministic`, `TestCancelledScanProducesNoResult`; persistence and cancel on PostgreSQL in `TestOfflineEndToEnd` and `TestCancelBeforeStartPublishesNothing` |

## M2 — AWS and MVP

| Item | Status | Evidence |
|---|---|---|
| Collectors EC2/VPC/EBS, S3, IAM (+ RDS, CloudTrail); identity check, pagination, bounded concurrency, coverage per service/region | done | `internal/collect/aws` tests on SDK fixtures |
| 20 MVP rules | done | catalog levels M (20) |
| Dashboard, history, export, OpenAPI | done | UI pages, `api/openapi.yaml`, route ↔ spec test |
| Tests on a real database; retry and fencing | done | `TestOfflineEndToEnd`, `TestLeaseExpiryFencesTheOldWorker`, `TestWorkspaceIsolation` pass |
| **Gate**: offline E2E; SDK fixture tests; partial scan keeps findings; 20 rules tested; live smoke documented or blocked | pass (live blocked) | E2E 2/2, SDK fixtures, partial scan (unit and DB), rules pass; live BLOCKED → `LIVE_NOT_VALIDATED` |

## M3 — Graph, potential paths, score, drift

| Item | Status | Evidence |
|---|---|---|
| Neo4j projection (constraint, batched MERGE, count check, READY, idempotent rebuild); outbox; Cytoscape view | done | `TestNeo4jProjectionAgreesWithMemory`: 15 labelled graphs projected twice, Cypher analyzer equals the in-memory analyzer |
| EXPOSED_TO, RUNS_AS, MAY_ASSUME, POLICY_GRANTS with states and evidence; analyzer with limits; choke points; paths screen; ≥15 labelled graphs | done | 16 graphs, `cspm paths`: 17/17 paths, 0 unlabelled, 16/16 choke sets |
| Priority score, fingerprints, lifecycle; mapping and drift; RDS and CloudTrail; 30 rules | done | score, scan, drift tests |
| **Gate**: synthetic 5k graph with time and memory report; labelled paths found with correct confidence, none in "no path" cases; 12 labelled drift pairs; no effective-access conclusion | pass (timings in-memory; Neo4j verified for correctness) | `benchmarks/results/perf-seed42.md` (5k: 583 ms median, 131 MiB heap); paths golden; 15 drift pairs |

## M4 — Remediation and GitHub

| Item | Status | Evidence |
|---|---|---|
| Two templates via hclwrite, restricted validation, re-evaluation on a new plan, diff/approval UI | done | restricted runner with terraform 1.9.8 and a provider mirror: `terraform fmt -check`, `validate`, fresh plans of the code before and after the patch, re-evaluation; both templates VALIDATED in the CLI, the integration test and the stack (E2E) |
| GitHub App, temporary token, draft PR only after approval | implemented | tested against an emulated API; github.com **unverified** |
| **Gate**: two end-to-end scenarios; regressions checked; changed commit, refused repository, double publish | pass (GitHub unverified, as the gate allows) | S3-01 and S3-04 end to end through UI, API, worker and git, VALIDATED with re-evaluation (target PASS, no new FAIL); regressions reject (unit); changed base, refused repository, double publish (unit + emulated GitHub); without GitHub the diff is exported (`/proposals/{id}/diff`) and publication is marked unverified |

## M5 — Hardening, MCP, benchmark, release

| Item | Status | Evidence |
|---|---|---|
| MCP server, 5 tools, tests | done | `internal/mcpserver` tests |
| Evaluation on the frozen set | done | `benchmarks/results/eval-set-v1.md` (130/130, with the shared-author caveat) |
| TerraGoat; Prowler/Checkov comparison | TerraGoat and Checkov done after V (2026-12-15/16, last section); Prowler BLOCKED | at the V gate (2026-12-13) TerraGoat and Checkov were not used yet; Prowler needs a live account. Done at the gate: a real terraform plan of the lab compared with the synthetic plan (`internal/scan/realplan_test.go`) |
| Performance tests | done | `benchmarks/results/perf-seed42.*` |
| Trivy, SBOM, signing; observability; Playwright; security tests; backup/restore; retention | partial | Playwright 7/7; security tests incl. injection on real PostgreSQL and Neo4j; Rego coverage 91.7%; backup/restore on a scratch database; Trivy/SBOM/cosign only in the GitHub workflows, no local runs |
| Release documentation; 3–5 min demo video | done without video | `docs/release-v1.0.md`; real screenshots of the demo scenario in `docs/screenshots/` (`tests/e2e/demo/screenshots.ts`); the video is not produced (decided 2026-12-14) |
| **Gate**: tag v1.0 reproduced on a clean checkout; all V requirements PASS or explicit blocker; no credentials in the repository; sanitized export | partly met | not tagged: reproduced from a clean tree instead; every V requirement is PASS or an explicit blocker (see Blockers); gitleaks: no leaks; export sanitized (canary tests) |

## E1 — Kubernetes (2026-12-14/15)

| Item | Status | Evidence |
|---|---|---|
| client-go collector and YAML import, one mapper | done | `internal/collect/k8s` (mapper, manifests, collector, client); `manifests_test.go`, `collector_test.go` (fake clientset: allow-listed requests only, Forbidden → DENIED, missing namespace → SKIPPED, no Secret/env value in records) |
| Own kind cluster, namespaces from an allow list, ServiceAccount with get/list only, no Secrets, logs, volumes or exec | done | `scripts/kind_lab.py`, `lab/kubernetes/scanner-rbac.yaml`; `kubectl auth can-i` checks in the script (secrets, configmaps, pods/log, pods/exec, delete: no); live test: listing Secrets and ConfigMaps is Forbidden |
| Rules on securityContext, limits, service exposure, RBAC, NetworkPolicy | 10 rules (K8S-01…K8S-10), 4 fixtures each, 13 Rego edge tests | `policies/kubernetes`, `policies/tests/k8s_test.rego` |
| Kubernetes Goat local with labels and Kubescape comparison | done | labels frozen before any run (`lab/external/kubernetes-goat/labels.json`, sha256 `05da728c…`, 76 verdicts); offline 76/76, live 76/76; Kubescape v4.0.21 on the same files: `benchmarks/results/goat-kubescape.md` |
| Investigation through MCP on the lab cluster | done | the worker reads the kind cluster (Compose override, `kind` network) and persists scans; the investigation runs through the real MCP server (stdio, `docker compose --profile mcp run`) with the scanner's own scripted client: `docs/investigations/2026-12-15-kind-lab-poor-registry.md` |
| **Gate**: 10 rules, 30 labelled cases, real collector on a cluster, a documented investigation using MCP | pass | 10 rules; 44 labelled cases in `eval-set-k8s-v1` (44/44) plus 76 Goat labels; `go test -tags live` 2/2 on kind; investigation transcript |

## E2 — Azure (2026-12-14/15)

| Item | Status | Evidence |
|---|---|---|
| azidentity, Resource Graph; scope on own subscriptions or resource groups, Reader role | implemented | `internal/collect/azure` (projected KQL, validated resource-group filter, paging, 403 → DENIED); `TestResourceGraphThroughTheSDK` runs the real SDK against a local TLS server (not Azure) |
| Storage Accounts, NSG, VM metadata; no VM created | done (offline) | mapper with documented defaults recorded as derived; DEMO subscription fixture `lab/fixtures/azure/demo-subscription.json` (generated, fictitious) |
| 8–10 rules | 10 rules (AZ-STG-01…05, AZ-NSG-01…02, AZ-VM-01…03), 4 fixtures each, 8 Rego edge tests | `policies/azure`, `policies/tests/azure_test.rego` |
| **Gate** (as for AWS: live only on an owned subscription) | pass offline; live **BLOCKED → LIVE_NOT_VALIDATED** | `eval-set-azure-v1` 33/33; no subscription |

## Blockers and what unblocks them

1. ~~Docker engine~~ resolved on 2026-12-09 (see Environment).
2. ~~Terraform~~ resolved on 2026-12-13 (downloaded and verified; see Environment).
3. **AWS sandbox**: separate account with MFA and budget alert, read-only role from `docs/aws-coverage.md`; run the `live` test and record its output here. Meanwhile the collector runs against the Moto emulator (not AWS; see 2026-12-15).
4. **GitHub**: private repository, GitHub App with Metadata read, Contents read/write, Pull requests write on the lab repository only; set `CSPM_GITHUB_*`.
5. **Azure subscription** (E2 live): an owned subscription or resource group, an identity with Reader only; run `cspm scan --azure-subscriptions <id>` and record the coverage here.

## Changes made during verification

- govulncheck reported 48 standard-library advisories on go1.26.0 → toolchain pinned to go1.26.12 → "No vulnerabilities found".
- golangci-lint 55 findings → fixed (errors.Is, explicit cleanup errors, `os.Root` for worktree copies so symlinks cannot escape, context-bound commands); intentional gosec cases justified inline → 0 issues.
- POLICY_GRANTS derivation dominated at 20k resources → candidate pruning by policy resource ARNs (same relations and paths).
- DEMO fixture: `block_public_acls` switched off "in the console" so the demo shows one confirmed drift on a security field.

## 2026-12-09 run with Docker (evidence)

All times UTC. Last code changes: 12:35 (`internal/worker`), 12:46 (`infra/compose/docker-compose.yml`).

- Integration: `TESTCONTAINERS_RYUK_DISABLED=true CSPM_REQUIRE_DOCKER=true go test -tags integration -count=1 -v ./tests/integration/...`
  → 6/6 PASS at 12:14 (162.8 s) and again at 12:48 on the final source (42.1 s): `TestOfflineEndToEnd`,
  `TestDemoScanDriftAndMCPReads`, `TestLeaseExpiryFencesTheOldWorker`, `TestCancelBeforeStartPublishesNothing`,
  `TestWorkspaceIsolation`, `TestNeo4jProjectionAgreesWithMemory`. The Ryuk reaper exits immediately on Docker Desktop
  for Windows; with it disabled the tests terminate their own containers (none left after either run).
- Unit and static checks after the last Go change (12:37-12:39): `go vet ./...` (also with `-tags integration`),
  `go test -race -count=1 ./...` → 22 packages ok, golangci-lint v2.15.0 → 0 issues.
- Compose: images rebuilt from the final tree at 12:46; `docker compose up -d --build --wait` → all services healthy,
  migrator exit 0; a second `up` without changes recreates nothing; no `cspm/*` image is pulled from a registry
  (`pull_policy: never`; with `cspm/cspm:dev` deleted, Compose rebuilt it and pulled nothing). Smoke: `/healthz` ok,
  `/readyz` ready, `/api/v1/me` 200 with the operator token (direct and through the UI proxy) and 401 without,
  catalog 30 rules; DEMO scan → PARTIAL (IAM coverage PARTIAL by design of the fixture), graph READY, 21 active
  findings, 4 potential paths, top choke point `i-web01` (3 paths), finding detail served; Prometheus targets
  `cspm-api` and `cspm-worker` up, `scans_total{status="PARTIAL",source_type="aws"} 1`; Grafana health 200.
  `seed-demo` is idempotent: run again, it returns the existing source and scan.
- E2E: `CSPM_E2E_CHANNEL=msedge npx playwright test` → 2/2 pass on every image build of the day (12:17, 12:34,
  12:40) and on the final images at 12:47 (7.5 s); the scan it creates is processed by the worker of that build.
- Backup/restore: dump + restore into a scratch database, identical counts, triggers active, scratch database dropped.

Bugs found and fixed on the way:

1. `GetFinding` selected unqualified columns in a JOIN (`id` ambiguous) → columns qualified (`qualified()` helper,
   `TestQualifiedColumns`); the finding detail endpoint works through the API and the UI.
2. `CreateDrift` sent a `[]string` as `uuid[]` → two UUID parameters; covered by `TestDemoScanDriftAndMCPReads`.
3. `TestMain` stopped the Neo4j container in a `defer` that never ran because of `os.Exit` → cleanup moved into
   `run()`; no test containers left after the two runs.
4. A worker shutdown marked in-flight jobs FAILED → the job is left for lease expiry. The decision is the pure
   function `classify` (`TestClassify`: a lost lease wins, a stopping worker never records a failure); the reclaim with
   a new attempt and a higher fencing token is covered by `TestLeaseExpiryFencesTheOldWorker`.
5. Compose `api` had no `build` section (it would have looked for `cspm/api:dev` in a registry) → added. That made
   `migrator` and `api` build the same tag; Compose labels each image with its service, so the tag flipped between two
   images and containers were recreated on every build → `migrator` has its own tag `cspm/migrator` (same binary).
6. Without `pull_policy`, the Compose specification has Compose try to pull a missing image before building it, so a
   public image named `cspm/...` would have run instead of this code, with the stack's secrets in its environment →
   `pull_policy: never` on every locally built service.
7. The read-only UI container needed a writable `/web/.next/cache` → tmpfs.
8. The E2E spec outside `web/` could not resolve `@playwright/test` → `tests/e2e/tsconfig.json` path mapping.
9. The runbook said `pg_restore --disable-triggers` was needed → verified it is not (triggers are created after the
   data) and corrected.

## 2026-12-09 evening: Neo4j stack, drift and remediation end to end (evidence)

All times UTC. Stack started with `--profile graph`, `CSPM_NEO4J_URL=neo4j://neo4j:7687`,
`CSPM_ALLOWED_REPOS=lab/golden-web`, `CSPM_REPOS=lab/golden-web=/repos/golden-web` and the clone from
`python lab/generate/make_lab_repo.py` (commit `436408288588…`, identical on two runs).
Images built at 16:38 from the final runtime source (last change 16:35).

- Neo4j in Compose: worker log `graph backend: neo4j`; a DEMO snapshot projected into Neo4j (47 nodes; EXPOSED_TO,
  MAY_ASSUME, POLICY_GRANTS among the relations); the paths API returns READY with the same 4 paths as the in-memory
  analyzer; `graph_projections.backend = neo4j` for every scan after the switch.
- Drift through the API and the UI: confirmed baseline → mode DRIFT, `aws_s3_bucket.customer_data`
  `public_access_block.block_public_acls` true → false DIFFERENT, DRIFT-01 FAIL; same pair unconfirmed →
  INTENT_VS_LIVE, DRIFT-01 NOT_APPLICABLE.
- Remediation through the API and the UI: S3-01 proposal → `INCOMPLETE` (fmt/validate skipped: no Terraform in the
  worker image), checks `allowed_files_only`, `no_secrets`, `hcl_syntax` PASS, diff of two lines in `main.tf`
  (`block_public_policy` and `restrict_public_buckets` → true), approval after acknowledgement, no worktree left.
- E2E 5/5, twice in a row; integration 7/7 (29.9 s); `go test -race ./...` 23 packages ok; golangci-lint 0 issues;
  `npm run check:api`, `typecheck`, `lint` pass.

Bugs found and fixed (continuing the list above):

10. Remediation could not run in the Compose stack at all: `CSPM_REPOS` was not passed to the containers and no clone
    was mounted → `CSPM_REPOS` in the shared environment, `infra/compose/repos` mounted at `/repos` (`CSPM_REPOS_DIR`),
    deterministic lab clone generator `lab/generate/make_lab_repo.py` (refuses to replace a directory it did not make).
11. Inside the container git refused the bind-mounted clone ("dubious ownership": another uid) → `safe.directory` for
    the configured clone path only, on the command line; the worker's git also runs with hooks and fsmonitor disabled
    (`TestWorktreeAtBaseCommitWithoutRunningRepositoryCode`: a post-checkout hook runs with plain git, not in the worker).
12. The worker's git used the host's git configuration: on Windows `core.autocrlf=true` checked out CRLF files, so the
    patch depended on where the worker ran → system and global configuration ignored, autocrlf off.
13. A failed proposal job left the proposal DRAFT forever (the UI showed "validation pending") → `RetryOrFail` marks it
    FAILED with the error code and message; FAILED added to the OpenAPI enum; the UI shows the error.
14. E2E signed in in every test and hit the API's sign-in rate limit (burst 5, then one per 12 s; the limit works as
    intended) → one UI sign-in per run in Playwright's global setup, session reused, file deleted at teardown.

When running Compose from Git Bash, `CSPM_REPOS=...=/repos/...` exported in the shell is rewritten to a Windows path
by MSYS; set it in `.env` (Compose reads the file itself) or use PowerShell.

## 2026-12-09: repeated proposal requests (evidence)

15. A repeated proposal request overwrote the existing proposal with a fresh DRAFT, even one with an approval in force
    or a publication (the pull request link was lost), and started another job → `StartProposal` keeps a proposal
    while it has an active job, an approval in force or a publication; anything else (failed, rejected, validated,
    incomplete, an expired approval, a draft without a job) is validated again. One transaction with a row lock:
    concurrent requests start one job.
16. The worker saved its result and completed its job in two unfenced steps: an attempt interrupted in between was
    re-run later and could overwrite an approval given meanwhile → `FinishProposal` does both in one fenced
    transaction and writes only over DRAFT or VALIDATING; a failed job (`RetryOrFail`) follows the same rule.
17. Approval and publication wrote the proposal without checking that it was unchanged since it was read →
    optimistic check on `updated_at` (`UpdateProposal`); otherwise 409 `PROPOSAL_CHANGED`.
18. The proposal id ignored the workspace, the repository and the base branch, so two workspaces (or repositories)
    with the same finding and commit shared one proposal → every request input is part of the id.

Evidence (UTC): `TestRemediationProposalLifecycle` extended (approval in force kept with no new job; expired approval
validated again; publication and its PR link kept; stale write → `PROPOSAL_CHANGED`; 4 concurrent requests → 1 job).
Mutation check: with the keep rule disabled the test fails ("repeated request over an approval in force: State DRAFT").
Then `go test -race ./...` 23 packages ok, golangci-lint 0 issues, `check:api`/`typecheck`/`lint` pass, integration
7/7 in 39.6 s at 17:22, images rebuilt at 17:23, E2E 5/5 twice (24.6 s, 16.3 s). The E2E remediation test now uses a
new commit object per run (`git commit-tree`, no branch moves), because a repeated run would rightly get the proposal
an earlier run approved; it also checks that requesting the same proposal again keeps the approval.

## 2026-12-13/14: Terraform validation, real plan, release (evidence)

All times UTC. Only Terraform 1.9.8 and hashicorp/aws 5.80.0 were downloaded at this point (Windows and
Linux, SHA-256 checked); TerraGoat, Checkov, Trivy and Syft were not used. No demo video (decided 2026-12-14).
No AWS account or GitHub App.

- Remediation runner: providers only from a read-only mirror (never downloaded), fake static credentials, placeholders
  only for sensitive inputs without a default; re-evaluation on fresh plans of the original and patched code. CLI:
  VALIDATED (fmt, validate, re-evaluation PASS). Stack: both templates VALIDATED (51 s first run, then 15 s).
- Real plan: `lab/generate/make_real_plan.py` (reproducible file) gives the same 61 results as the synthetic plan except
  IAM-03 on the auditor role (trust policy known only after apply → UNKNOWN); 2 of 4 paths need that trust and disappear.
- Tests added: runner unit tests (incl. real terraform), worktree, scan re-evaluation, Rego coverage (91.7%, floor 90%),
  contract validator, integration: remediation with real terraform, injection payloads (SQL and Cypher), scan list;
  E2E: every page renders, both remediation templates (strict VALIDATED mode), failed proposal.
- Clean tree (2026-12-14, the 325 repository files copied into an empty directory): doctor; gitleaks no leaks;
  vet; gofmt; `go test -race ./...` 24 packages ok; golangci-lint 0 issues (after the fix below); govulncheck none;
  npm ci, check:api, typecheck, lint, build; Compose on fresh volumes healthy; E2E 7/7 with VALIDATED required;
  integration 9/9 (48.8 s), remediation also with real terraform (90 s); `down -v`.
- Main tree afterwards: `go test -race ./...` 24 packages ok, golangci-lint 0 issues.

Bugs found and fixed (continuing the list above):

19. The lab code declared an unused `data "aws_caller_identity"`, so it could never be planned offline as intended → removed.
20. The lab code's database had none of the tags the scenario and the synthetic plan declare (classification,
    criticality, visibility, owner) → added; found by comparing a real plan with the synthetic one.
21. The worker never re-planned (re-evaluation always SKIPPED), and terraform init could have reached the registry →
    restricted runner with a provider mirror and fresh plans before/after; terraform in the worker image (pinned,
    SHA-256); plugin cache volume created with the worker's owner (it was root-owned: init failed).
22. Undocumented 400/404 responses on the resources, findings, paths and export endpoints → added to OpenAPI.
23. The contract validator accepted null for non-nullable properties → strict (nullable only where declared).
24. `GET /scans` returned `coverage: null`, so the overview and scans pages failed in the browser (seen in the demo
    screenshot; no test opened them signed in) → coverage loaded for each page of scans; E2E opens every page.
25. On a fresh volume Postgres was reported healthy while its init-time server ran on the unix socket only, so the
    migrator failed on the first start of a clean checkout → healthcheck over TCP.
26. errorlint: a wrapped error formatted with %v in `internal/reeval` (found by lint on the clean tree) → %w.

## 2026-12-14/15: E1 Kubernetes and E2 Azure (evidence)

Times UTC. Goal: complete and verifiable without any cloud account. No Azure subscription.

- Stack change recorded first: ADR-0010. Rules live in `policies/{aws,kubernetes,azure}` with the shared library moved to
  `policies/lib` (bundle hash changed; eval-set-v1 re-run: still 130/130, bundle `bundle-ea7ba6ad79d3`).
- Goat labels written at 2026-12-14 18:31:24 (recorded in the file) before any scan of Goat; then the offline scan,
  Kubescape (report generated 18:33:10), and only after that the kind lab: `kind_lab.py up` 56 s; 0 pods outside
  kube-system/local-path-storage; scanner identity checks 10/10 as expected; then the live scan. Live scan: 220 resources, coverage complete, 34 findings; the one finding without a label was kubeadm's
  own `kubeadm:cluster-admins` binding to cluster-admin → the baseline (not the rule) now approves that group; the frozen
  sets do not change (their hashes were checked).
- Stack: worker on the `kind` network (`docker-compose.kind.yml`), Kubernetes LIVE and Azure DEMO sources through the API:
  COMPLETED, graph READY. Incident simulation on 2026-12-15 14:18: patch of `poor-registry-deployment` (privileged,
  hostNetwork) and its Service (NodePort) between two scans (33 → 36 findings); MCP playbook transcript written; patch
  reverted, third scan: the three findings RESOLVED, live labels 76/76 again.
- Tests: unit 26 packages / 116 test functions with `-race`; Rego 27 tests, coverage 92.9%; integration: the new
  multi-source test and the affected ones (6, 69.5 s), then the whole suite 10/10 with real terraform (162.5 s); live Kubernetes 2/2; E2E 9/9 (53 s, VALIDATED required); golangci-lint v2.15.0 0 issues;
  govulncheck: no vulnerabilities (after the x/net bump); gitleaks v8.28.0 on the 420 repository files: no leaks.
- Not re-measured: the performance benchmark (`perf-seed42`, V bundle); no Kubernetes or Azure performance number is claimed.

Bugs found and fixed:

27. Every MCP read (findings, paths, exposure, config changes, coverage) used the latest complete snapshot of the whole
    workspace: with several sources the answer came from whichever source ran last (the V integration test even logged
    it for the AWS DEMO bucket after a Terraform scan). Now each answer uses the snapshots of the resource's own source
    (coverage: of the provider in the scope); index `resources_key`; integration test with Kubernetes and Azure sources.
28. govulncheck: golang.org/x/net v0.62.0 (pulled by the new SDKs) is affected by GO-2026-7051 → v0.64.0.
29. The exposure note of the MCP/REST answer described only AWS evidence → now also Kubernetes and Azure.
30. An E2E test selected the DEMO mode by a non-exact label; the new "Azure DEMO" option made it ambiguous → exact match.

## 2026-12-15: the AWS collector against an emulator (evidence)

An AWS emulator exercises the collector's real SDK calls without an account. LocalStack's current images need an
account (auth token), so Moto 5.2.7 is used (open source, no account).

- `tests/emulator/aws_moto_test.go` (tag `emulator`): Moto in a container (Testcontainers); the test seeds S3, S3 Control,
  IAM, EC2, RDS and CloudTrail with its own write calls; the collector is the production `SDKFactory` (new
  `NewSDKFactory(cfg)`, which still drops any endpoint override): the SDK resolves the official endpoints and only the
  test's HTTP transport sends them to the emulator, refusing any host outside `*.amazonaws.com`.
- First run: EC2, IAM, RDS, CloudTrail COMPLETE with the expected verdicts; S3 buckets listed but **not read**. Second
  run after fix 31: S3 PARTIAL on `ServerSideEncryptionConfigurationNotFoundError`. After fix 32: all 5 services COMPLETE,
  22/22 expected verdicts, 28 resources, 57 evaluations (5.2 s). `go test -race ./...` 26 packages ok; golangci-lint 0 issues.
- This is not live validation: Moto is not AWS. `LIVE_NOT_VALIDATED` stays.

31. The collector read a bucket only when `ListBuckets` reported its region (`BucketRegion`); otherwise it skipped it with a
    note while S3 coverage stayed COMPLETE, so an in-scope bucket could go unread without a gap → the region is asked
    with `GetBucketLocation` (new read-only permission `s3:GetBucketLocation`); a bucket whose region stays unknown makes the
    coverage PARTIAL. Unit test `TestBucketWithoutReportedRegion`.
32. A bucket without an encryption configuration made S3 coverage PARTIAL, although AWS documents SSE-S3 as the base
    encryption of every bucket since 2023-01-05 → recorded as SSE-S3, derived (MEDIUM confidence), like the other documented
    defaults. Unit test `TestBucketWithoutEncryptionConfigurationUsesTheDocumentedDefault`.

## 2026-12-15/16: independent evaluation, IAM evaluator, coverage extension C1 (evidence)

Goals: an evaluation on labels the rules' author did not write, larger coverage and real IAM analysis, all without a
cloud account (ADR-0011). Labels below were frozen (hash files) before the scanner ran on them.

| Item | Status | Evidence |
|---|---|---|
| Independent labels: Kubescape's own rule tests | done | `benchmarks/results/kubescape-testcases.md`: 133 cases, 157/174 objects; 0 unexplained disagreements |
| Independent labels: Checkov's own tests | done | `benchmarks/results/checkov-testcases.md`: 37 checks, 145/180 evaluated, every disagreement classified (`benchmarks/checkov-testcases-review.json`) |
| TerraGoat, labelled before the first run, vs Checkov CLI 3.4.15 | done (static plan) | `lab/external/terragoat/labels.json` (15) and `labels-v2.json` (25), hashes in `.sha256`; `benchmarks/results/terragoat.md` cspm 12/15, Checkov 7/15; `terragoat-v2.md` cspm 22/25, Checkov 13/25 |
| IAM evaluator (identity, boundary, resource, session, SCP/RCP; all condition operators; three-valued) | done | `internal/iampolicy/eval.go`, 20 test functions from the documented rules; graph wiring `internal/graph/iam.go` (POLICY_GRANTS, MAY_ASSUME), 3 graph tests; bucket policy documents collected (`s3:GetBucketPolicy`); SCPs/RCPs from the baseline |
| AWS coverage: 11 services + account settings, 27 rules | done (offline, emulator) | `internal/collect/aws/more.go`, `internal/collect/terraform/more.go`; Moto test `aws_moto_more_test.go`: 13 collectors COMPLETE, 27 verdicts; **LIVE_NOT_VALIDATED** |
| Kubernetes: 6 rules, Ingress objects | done (live on kind) | K8S-11…16; `list ingresses` added to `lab/kubernetes/scanner-rbac.yaml`; live 2/2 |
| Azure: 5 rules over Key Vault, SQL, App Service | done (offline) | AZ-KV-01/02, AZ-SQL-01/02, AZ-APP-01; DEMO subscription extended (19 findings) |
| New frozen sets | done | `eval-set-v3` 238/238, `eval-set-k8s-v3` 84/84, `eval-set-azure-v2` 53/53; earlier sets unchanged (hashes verified) |

Commands run on 2026-12-16 (Docker Desktop started from a normal terminal): `go test -race ./...` (142 test functions,
39 packages) pass; `go vet` clean; golangci-lint v2.15.0 0 issues (also `--build-tags emulator`); govulncheck v1.1.4
no vulnerabilities; gitleaks v8.28.0 no leaks in `internal cmd tests policies lab benchmarks scripts docs .github` and
the Compose file; `go test -tags emulator ./tests/emulator/` 2/2 (17 s); `go test -tags integration ./tests/integration/`
10/10 (51 s); `python scripts/kind_lab.py up` (RBAC re-applied, `can-i` checks as before) then
`go test -tags live -run Kubernetes ./tests/integration/` 2/2 and `cspm labels` with Goat `labels-v2.json`: live 76/76,
offline 76/76; Compose rebuilt with the lab settings, `CSPM_E2E_CHANNEL=msedge CSPM_E2E_EXPECT_VALIDATED=1 npx playwright test`
9/9 (46 s); every frozen set evaluated (v1 122/122 + 8 stale, v2 133/133, v3 238/238, k8s-v2 54/54, k8s-v3 84/84,
azure-v1 33/33, azure-v2 53/53); `cspm paths` 17/17; `cspm bench` (88 rules, idle machine) 20,000 resources median 2.18 s.

Not re-run: the Goat comparison with the Kubescape CLI (`benchmarks/results/goat-kubescape.md`): its labelled rules did
not change in this round. The investigation through MCP was not repeated.

Bugs found and fixed (the independent labels found most of them):

33. Ephemeral (debug) containers were not read; K8S-01/02/03 could miss a privileged debug container → mapped like other
    containers, with a role; K8S-04 excludes them (they cannot set resources) and now includes init containers (v2).
34. Windows pods failed Linux-only settings (K8S-02, K8S-06) → NOT_APPLICABLE when the pod declares Windows (v2).
35. Manifests under API versions the server no longer serves (`batch/v1beta1` CronJob, `extensions/v1beta1`…) were
    skipped as unsupported → read as the current version with the same template, counted in coverage.
36. A Service whose named `targetPort` matches no container port was treated as exposing the workload (K8S-07) → routable
    only when a container declares that port name and protocol.
37. K8S-08 skipped wildcard Roles in kube-system; K8S-06 missed NET_RAW, SETPCAP, MAC_OVERRIDE, MAC_ADMIN (v2).
38. EC2-04 stayed UNKNOWN when a CIDR known at plan time (0.0.0.0/0) sat next to an unknown part of the rule set → FAIL on
    the known CIDRs, with `rule_set_partly_unknown` in the evidence (v2).
39. The Terraform importer ignored a subnet's `map_public_ip_on_launch`: an instance there gets a public IP at launch →
    derived (MEDIUM). Found on TerraGoat.
40. Identity-policy grants limited to a key prefix (`bucket/reports/*`) produced no POLICY_GRANTS relation; denies in bucket
    policies, permissions boundaries and SCPs were ignored → the IAM evaluator (ADR-0011).
41. The public-policy check treated `ForAllValues:` and `...IfExists` conditions as restricting a `*` principal; both hold
    when the key is absent (anonymous caller) → they restrict nothing.
42. An empty EKS `public_access_cidrs` counted as restricted; EKS applies 0.0.0.0/0 → derived default.
43. Optional+computed Terraform attributes the configuration does not set (password reuse prevention, DynamoDB PITR) were
    UNKNOWN ("known after apply") although AWS documents their default → documented default, derived.
44. The EKS `encryption_config.resources` field is deprecated (EKS encrypts all API data by default) → EKS-02 asks for a
    customer-managed KMS key (CIS EKS 5.3.1), severity low.
45. Benchmark harness: the static planner dropped nested blocks named `provider` (EKS `encryption_config`); Checkov's
    test fixtures that share one parent were judged together → each child gets its own parent stub.
46. While writing the C1 rules, the file of the existing EC2-06 (owner tag on instances) was overwritten by a new rule with
    the same id. Found by the golden test, restored byte for byte from the previous build's embedded bundle (every other rule
    file compared identical), and the new rule renumbered EC2-08.

## 2026-12-23: first run on GitHub Actions (evidence)

Commit a989951, times UTC. Passed: go, web, integration, kubernetes-lab. Failed: secrets, e2e, images. Causes and fixes:

47. secrets: gitleaks-action ran its default gitleaks 8.24.3, which reports two fake values in
    `internal/redact/redact_test.go` (the test inputs of the redactor); the pre-commit hook and the local runs use 8.28.0,
    which reports none. No real secret was involved → `GITLEAKS_VERSION` pinned to the pre-commit version.
48. e2e: `cspm bootstrap` wrote the Neo4j secret files with mode 0600. Compose bind-mounts them with their host mode, so on
    Linux the worker (uid 10001, no capabilities) and Neo4j could not read them and stopped; Docker Desktop on Windows does
    not enforce those modes, so local runs never showed it. Reproduced on a Linux volume → the files are 0644 inside a 0700
    directory, with a unit test for the modes.
49. images: packages with fixed critical advisories. Web: OpenSSL of the pinned Alpine base and `tar` bundled with npm →
    `apk upgrade`, and npm, yarn and corepack are no longer shipped. Worker: Debian updates → `apt-get upgrade`.
    Worker, the Terraform 1.9.8 binary (Go 1.22.7, x/crypto 0.21.0): fixed critical advisories, e.g. CVE-2024-45337 →
    Terraform 1.17.3 everywhere it is pinned (image, `scripts/fetch_terraform.py`, lab code, fixtures).

Terraform 1.17.3, checked locally: both archives match HashiCorp's SHA256SUMS. The regenerated real plan of the lab differs
from the previous one only in the version field; Checkov's test cases give the same verdicts (145/180); unit tests pass;
integration 10/10 (remediation with real Terraform included); the deterministic lab commit is now `590c10a`.

Compose stack, checked locally: with secrets and clone on Linux volumes owned by another uid it starts healthy (before the
Terraform upgrade); with the images built after it, E2E 9/9 in one run with VALIDATED required and an empty provider cache
(first proposal 23 s). An earlier run on the same machine, in parallel with the integration tests and the Checkov
comparison, exceeded the 120 s limit in one remediation test (99 s for the proposal alone).

Advisories (OSV, GitHub, NVD): none critical for the web image's Alpine and npm packages, none critical with a Debian 12 fix
that applies to the worker's packages; for the modules of Terraform 1.17.3 the highest rating is high (7.5, denial of
service in Go 1.26.11 and x/net, published 2026-12-08, no newer Terraform release yet). Trivy itself was not run locally.
