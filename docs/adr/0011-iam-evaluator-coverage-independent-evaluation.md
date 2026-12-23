# ADR-0011: IAM policy evaluator, coverage extension C1 and independent evaluation

Status: accepted (2026-12-15/16)

## Context

After V, E1 and E2 three goals remained that need no cloud account: an evaluation whose labels
were not written by the rules' author, a much larger rule coverage, and IAM analysis beyond reading policy
text. Until then `internal/iampolicy` read identity policies as text: a matching Allow made a POLICY_GRANTS
relation INFERRED, conditions made it UNKNOWN, and boundaries, bucket policies, SCPs and most denies were not
considered (SPEC §9 listed them as out of scope). The catalog had 50 rules over 5 AWS services, and every
labelled set had the same author as the rules.

## Decision

### 1. IAM evaluator (`internal/iampolicy/eval.go`)

- **The documented decision logic**, over policy text: an explicit Deny in any layer wins; an Allow is needed
  from the identity policies (or, in the same account, from the resource-based policy); a permissions boundary
  and session policies limit identity-based permissions; every level of supplied SCPs and RCPs must allow;
  cross-account requests need both the identity side and the resource policy. Grants of a resource policy to
  the account delegate to identity policies; to the role ARN or `*` they stay limited by the boundary; to the
  session or user ARN they do not (IAM User Guide, "Policy evaluation logic", "Permissions boundaries").
- **Three-valued.** Every condition operator of the IAM grammar is implemented (String, Numeric, Date, Bool,
  Binary, IpAddress, Arn, Null, `...IfExists`, `ForAllValues:`, `ForAnyValue:`, negated operators, policy
  variables with defaults). A key that depends on the request (source IP, MFA, time, TLS, external id) is
  UNKNOWN, so a decision that depends on it is UNKNOWN, never ALLOW. Keys known at scan time are supplied: the
  principal's ARN, account, type and tags, the resource account, and `aws:username` (absent for a role).
- **What an unread layer does.** A layer known to exist but not read (a boundary whose document was not
  collected) makes the decision UNKNOWN. A layer that may not exist and can only deny (a bucket policy not
  collected, SCPs not supplied, session policies) is listed in `Decision.Unevaluated` and does not change an
  ALLOW; it is documented in LIMITATIONS.md. A cross-account request with an unread resource policy is UNKNOWN.
- **In the graph** (`internal/graph/iam.go`): POLICY_GRANTS and MAY_ASSUME are decided by the evaluator.
  ALLOW → INFERRED, UNKNOWN → UNKNOWN, DENY → no relation; never OBSERVED (ADR-0007). Data actions are
  evaluated on a representative object plus one object per key pattern the policies name, so a grant or a
  deny limited to a prefix is not missed. A trust policy naming an account or `*` is evaluated against every
  role whose own policies can call `sts:AssumeRole`. Resources of one scan scope are taken to share an account
  when their ARNs do not say otherwise (a Terraform workspace whose providers span accounts is a documented
  limit). An RDS grant that names a DbiResourceId the scanner does not collect is UNKNOWN.
- **New inputs.** The bucket policy document (`s3:GetBucketPolicy`, configuration, never object content), and
  owner-supplied SCPs/RCPs in the baseline (`organization_policies`, one list per organization level). The
  scanner does not read AWS Organizations.
- **Not claimed.** Agreement with AWS's own engine (IAM Policy Simulator, Access Analyzer) needs an account and
  is not measured. ACLs, VPC endpoint policies, KMS key policies on encrypted objects, permission sets and
  service-specific authorization are not evaluated. A relation stays a *potential* path element.

### 2. Coverage extension C1 (38 rules, level `C1`)

- **AWS** (27 rules): KMS (rotation, public key policy), Lambda (public resource policy, URL without auth),
  DynamoDB (PITR), SQS (public policy, encryption), SNS (encryption, public policy), ELBv2 (HTTP redirect,
  invalid headers, access logs), ECR (scan on push, immutable tags, public policy), EKS (open public endpoint,
  customer-managed key, control-plane logs), IAM account (password policy, root MFA, root keys, console users
  without MFA, access key age), EBS encryption by default, GuardDuty and AWS Config per region, CloudFront
  viewer protocol. Live collection uses only read calls on configuration (listed in `docs/aws-coverage.md`);
  it never reads objects, items, messages, images, code, environment variables, key material or findings, and
  records access keys by status and age only (no key id). The AWS SDK service clients for these services are
  added (same SDK family as ADR-0006). "Public" for a resource policy follows the S3 User Guide's definition
  (`iampolicy.PublicPolicy`): conditions on fixed values of restricting keys make a `*` principal non-public;
  `ForAllValues` and `...IfExists` conditions restrict nothing (they hold when the key is absent).
- **Kubernetes** (6 rules): hostPath volumes, hostPort, seccomp RuntimeDefault/Localhost, read-only root
  filesystem, pinned images, Ingress TLS. The collector reads Ingress objects (`list ingresses`, added to the
  lab's least-privilege role) and records host paths, host ports and seccomp profiles.
- **Azure** (5 rules): Key Vault purge protection and network exposure, SQL server public access and minimum
  TLS, App Service HTTPS only, from three more projected Resource Graph queries.
- Defaults: a value documented for an unset field is recorded as derived (MEDIUM confidence), including
  optional+computed Terraform attributes the configuration does not set (for example
  `password_reuse_prevention` → 0, PITR → off, SSE-SQS → on); a policy or child resource the plan does not
  contain stays UNKNOWN, since it may be managed elsewhere.

### 3. Independent evaluation (comparators only, never the core)

- Labels not written by the rules' author: Kubescape's own rule test cases (regolibrary `63c927ff`), Checkov's
  own resource-check tests (checkov `cff67cf3`, release 3.4.15), and TerraGoat (`729f8da6`) labelled from its
  code before cspm or Checkov ran on it, compared with the Checkov CLI 3.4.15 (private Python venv in `.tools/`,
  benchmark only). Sources are fetched at pinned commits by `scripts/fetch_lab_tools.py`.
- Harness rules: Checkov's Terraform cases are planned offline with terraform 1.9.8, and since 2026-12-23 with 1.17.3 (same verdicts) (fake credentials, skip
  validation, nothing applied); a case terraform cannot plan falls back to a static plan of its HCL
  (`benchmarks/hcl_to_plan.py`); a child resource (queue policy, Lambda permission…) gets its own parent stub so
  it is judged alone; Checkov has no declared intent, so the comparison baseline declares everything private.
  Every disagreement is classified by hand (`benchmarks/checkov-testcases-review.json`, `explain()` in
  `benchmarks/kubescape_testcases.py`); categories distinguish cspm errors (fixed, see PROGRESS.md) from
  definition differences, invalid fixtures, harness limits and documented defaults.
- Rule versions: a rule-logic change bumps `version`; frozen sets are never relabelled. A case labelled for
  another version is reported as stale and excluded from metrics; a new set version carries the new labels
  (`eval-set-v2/v3`, `eval-set-k8s-v2/v3`, `eval-set-azure-v2`, Goat `labels-v2`, TerraGoat `labels-v2`).

## Consequences

- 88 rules. The rule bundle and the graph cost more: on 20,000 synthetic resources the median end-to-end time
  is 2.18 s with peak heap 474 MiB (2.38 s and 389 MiB before, 50 rules; `benchmarks/results/perf-seed42.md`).
- More relations are UNKNOWN where the evidence is missing (an unread boundary), and fewer are INFERRED where
  a deny, a boundary or an SCP removes them. The labelled path graphs are unchanged (graph-level fixtures).
- The new AWS services are verified against the Moto emulator and on fakes only: **LIVE_NOT_VALIDATED**. The
  Azure types stay offline. The Kubernetes additions are verified live on the kind lab.
