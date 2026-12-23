# Cloud Security Scanner v1.0 — release notes

Scope: level **V** of SPEC.md (milestones M0–M5). Extensions E1 (Kubernetes) and E2 (Azure) come after V
by design and have their own notes: [release-e1-e2.md](release-e1-e2.md).

**Status: not tagged.** The gate "tag v1.0 reproduced on a clean checkout" is met as closely as possible
without a tag: the repository files were copied into an empty directory and everything was rebuilt and
re-run there (see *Verification*).
Every claim below has a command and its output in [PROGRESS.md](../PROGRESS.md) and
[TEST_MATRIX.md](../TEST_MATRIX.md); nothing is claimed for what was not run.

## What v1.0 does

- **Sources.** Terraform plan JSON import (allow-listed fields, sensitive values dropped, unknown values kept
  UNKNOWN); a read-only AWS collector for EC2/VPC/EBS, S3, IAM, RDS and CloudTrail (identity check, pagination,
  bounded concurrency, coverage per service and region); a recorded DEMO account.
- **Rules.** 30 OPA/Rego rules embedded in the Go engine, each with four contract fixtures; five evaluation
  states (PASS, FAIL, UNKNOWN, NOT_APPLICABLE, ERROR). Absent data is never treated as safe.
- **Potential paths.** Graph of exposure, identities and data stores (in memory or projected into Neo4j);
  relations OBSERVED, INFERRED or UNKNOWN with evidence; bounded search; choke points. A potential path is not
  demonstrated access and contains no exploitation steps.
- **Score and lifecycle.** Priority intervals when inputs are unknown, fingerprints, NEW / PERSISTING /
  RESOLVED / NOT_REASSESSED.
- **Drift.** Applied (confirmed) Terraform baseline versus the live inventory; without confirmation only
  intent versus live, and the DRIFT-01 rule is not applied.
- **Remediation as code.** Two templates (S3 Block Public Access, S3 versioning) rewritten with hclwrite in an
  isolated git worktree of an authorized repository at an authorized commit; validated in a restricted runner
  (`terraform fmt -check`, `terraform validate`, then fresh plans of the code before and after the patch and
  re-evaluation: target PASS, no new FAIL). Providers come only from a local mirror; nothing is downloaded,
  applied or merged. Approval is bound to the patch hash and base commit for one hour; publication as a draft
  pull request goes through a GitHub App.
- **Interfaces.** REST API (OpenAPI 3, contract-tested), Next.js UI, read-only MCP server (5 tools), CLI.
- **Operations.** PostgreSQL job queue with lease, heartbeat and fencing; atomic, immutable snapshots; Docker
  Compose bound to loopback; Prometheus metrics and a Grafana dashboard; runbooks; backup/restore; retention.

## Verification

Run on 2026-12-14 from a clean tree (the repository files copied into an empty directory); details in
[Verification results](#verification-results).

## Reproduce

```
go run ./cmd/cspm doctor
go test -race ./...
go run ./cmd/cspm bootstrap --dir infra/compose
python scripts/fetch_terraform.py        # terraform + provider mirror, verified (optional: validation)
python lab/generate/make_lab_repo.py     # lab repository for remediation (optional)
docker compose -f infra/compose/docker-compose.yml --profile graph up -d --build --wait
cd web && CSPM_E2E_TOKEN=<operator token> npx playwright test
```

Compose variables for the full scenario: `CSPM_NEO4J_URL=neo4j://neo4j:7687`, `CSPM_ALLOWED_REPOS=lab/golden-web`,
`CSPM_REPOS=lab/golden-web=/repos/golden-web`, `CSPM_TF_MIRROR_DIR=<absolute path of .tools/tf-mirror>`.

## Not in this release (explicit blockers)

| Item | Why | Unblocked by |
|---|---|---|
| Live AWS collection | no sandbox account: `LIVE_NOT_VALIDATED` | an owned sandbox with the read-only role of `docs/aws-coverage.md` |
| Prowler comparison | runs on a live account only: N/C | the sandbox above |
| Draft PR on github.com | no GitHub App; tested against an emulated API only | a GitHub App on a private lab repository |
| Tag v1.0, CI, release workflow (Trivy, SBOM with Syft, keyless cosign signatures) | not run before the first publication | the GitHub workflows, then a tag |
| Local Trivy and Syft runs | not run locally | a local run |
| TerraGoat evaluation, Checkov comparison | not done at v1.0 | done since (see `release-c1.md`) |
| Demo video (3–5 min) | not produced (decided 2026-12-14); real screenshots of the demo scenario in `docs/screenshots/` | — |

## Verification results

| Check | Result |
|---|---|
| `cspm doctor`, gitleaks, `go vet`, gofmt, govulncheck | pass; no leaks; no vulnerabilities |
| `go test -race ./...` | 24 packages ok (104 test functions; Rego coverage 91.7%) |
| golangci-lint v2.15.0 | 0 issues |
| Web: `check:api`, typecheck, lint, production build | pass |
| Compose on fresh volumes (graph profile, lab repository, provider mirror) | all services healthy; `/healthz`, `/readyz` ok |
| Playwright E2E (VALIDATED required) | 7/7 |
| Integration on PostgreSQL 17.12 and Neo4j 5.26.35 | 9/9; remediation with real terraform also passes |
| Remediation | S3-01 and S3-04 VALIDATED: `terraform fmt -check`, `validate`, fresh plans and re-evaluation PASS |
| Real `terraform plan` of the lab vs the synthetic plan | same 61 results except one expected UNKNOWN |

Bugs found and fixed during this verification are listed in PROGRESS.md (items 19–26), among them a
first-start failure of Compose on a fresh volume and an overview page that failed in the browser.
