# IAM evaluator, coverage extension C1 and independent evaluation (2026-12-16)

Not tagged. Design: [ADR-0011](adr/0011-iam-evaluator-coverage-independent-evaluation.md).
Evidence: [PROGRESS.md](../PROGRESS.md) (section 2026-12-15/16) and `benchmarks/results/`.

## What changed

- **IAM evaluator.** POLICY_GRANTS and MAY_ASSUME follow AWS's documented decision logic over identity policies,
  permissions boundaries, bucket and trust policies and owner-supplied SCPs/RCPs, with every condition operator and
  three-valued results: a condition on request context gives UNKNOWN, an explicit deny removes the relation. Bucket
  policy documents are collected (`s3:GetBucketPolicy`). Relations stay INFERRED or UNKNOWN, never OBSERVED.
- **88 rules** (38 new, level C1):
  - AWS: KMS-01/02, LAMBDA-01/02, DDB-01, SQS-01/02, SNS-01/02, ELB-01/02/03, ECR-01/02/03, EKS-01/02/03,
    IAM-07…11, EC2-08, GD-01, CFG-01, CF-01, with 11 new collectors and IAM account settings (read-only calls listed in
    [aws-coverage.md](aws-coverage.md));
  - Kubernetes: K8S-11…16 (hostPath, hostPort, seccomp, read-only root filesystem, pinned images, Ingress TLS), with
    Ingress objects read by the list-only scanner identity;
  - Azure: AZ-KV-01/02, AZ-SQL-01/02, AZ-APP-01 from three more Resource Graph queries.
- **Independent labels.** Kubescape's and Checkov's own test cases and TerraGoat (labelled before the first run) are
  compared at pinned commits; every disagreement is classified by hand.

## Results

| What | Result |
|---|---|
| Kubescape's own rule tests (15 controls) | 157/174 objects; 0 unexplained disagreements |
| Checkov's own tests (37 checks, planned offline) | 145/180 evaluated resources; 0 unclassified disagreements |
| TerraGoat, same labels for both tools | cspm 22/25, Checkov CLI 3.4.15 13/25 (cspm on a static plan) |
| New frozen sets | AWS v3 238/238, Kubernetes v3 84/84, Azure v2 53/53 |
| Emulator (Moto 5.2.7) | 16 collectors COMPLETE; 27 C1 verdicts on seeded resources |
| Live kind lab | 2/2 live tests; Goat labels v2 76/76 live and offline |
| 20,000 synthetic resources | median 2.18 s, peak heap 474 MiB (2.38 s / 389 MiB with 50 rules) |

14 defects found by this work are listed and fixed in PROGRESS.md (items 33–46), among them: debug containers not read,
removed Kubernetes API versions skipped, a subnet's public-IP default ignored, prefix-limited IAM grants missed, vacuous
`ForAllValues`/`IfExists` conditions treated as restrictions.

## Still not validated

AWS and Azure live collection (`LIVE_NOT_VALIDATED`: no sandbox account, no subscription), Prowler (needs an account),
agreement with AWS's own IAM engine (Policy Simulator, Access Analyzer; needs an account), CI and release workflows
(results here come from local runs).
