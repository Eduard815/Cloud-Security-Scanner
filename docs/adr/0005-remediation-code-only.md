# ADR-0005: Remediation only in code, through a reviewed pull request

Status: accepted (M0, 2026-12-08)

## Context

Automatic cloud changes are risky and irreversible; reviewers need a minimal diff.

## Decision

The remediator reads HCL from an isolated git worktree at the authorized base commit, rewrites it with `hclwrite` (never regex), produces a deterministic unified diff with a SHA-256 patch hash, and validates it (allowed files only, protected blocks unchanged, no secrets, syntax, canonical format, idempotency, `terraform fmt`/`validate` in a restricted runner when available, re-evaluation on a fresh plan). Approval binds the patch hash and base SHA for one hour; publishing re-checks both and opens a draft PR through a GitHub App. No merge, no apply, no force push.

## Consequences

Missing tools make a proposal INCOMPLETE rather than VALIDATED; approving it requires an explicit acknowledgement that is audited.

## Implementation note (2026-12-13)

The restricted runner (`internal/remediate`, `internal/reeval`) gets Terraform providers only from a read-only
filesystem mirror (`provider_installation { filesystem_mirror }`, no direct installation), so it never downloads
anything; unpacked providers are cached in a volume. It passes no inherited environment except `PATH`, uses fake
static AWS credentials and disables the metadata service, and gives a placeholder only to sensitive root variables
without a default (the importer drops sensitive values, so the placeholder cannot change a result). Re-evaluation
plans the original code and the patched code in that runner and compares the two scans: the target must PASS and
no finding may appear. If the original code cannot be planned there (no terraform or mirror, data sources that call
AWS, a remote backend, other required inputs), re-evaluation is SKIPPED; if only the patched code fails, it is FAIL.
The worker image carries terraform (version and SHA-256 pinned); the mirror comes from `scripts/fetch_terraform.py`.
