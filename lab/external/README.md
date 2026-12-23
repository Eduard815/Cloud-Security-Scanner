# External vulnerable environments (L3)

## TerraGoat (plan only, never applied) — done

Commit `729f8da62c6a` of https://github.com/bridgecrewio/terragoat (`terraform/aws`), fetched by
`python scripts/fetch_lab_tools.py terragoat` into `.tools/external/terragoat` (git-ignored, never applied).

- `terragoat/labels.json` (15 verdicts, sha256 in `labels.sha256`) was written from the code and the rule text and
  frozen at 2026-12-15 19:46 UTC, before cspm or Checkov ran on TerraGoat. `labels-v2.json` (25 verdicts) keeps every
  v1 label and adds the resource types supported after ADR-0011 (KMS, ECR, EKS, Lambda); frozen at 2026-12-16 00:24 UTC,
  before cspm ran its new rules on TerraGoat. Same author as the rules.
- Planning TerraGoat needs an AWS account (`data.aws_caller_identity`, an S3 backend), so cspm scans a **static plan**
  of the HCL (`benchmarks/hcl_to_plan.py`: no provider schema, interpolations unknown); Checkov 3.4.15 scans the HCL.
- Run: `python benchmarks/terragoat_compare.py [labels.json|labels-v2.json]` → `benchmarks/results/terragoat*.md`
  (v1: cspm 12/15, Checkov 7/15; v2: cspm 22/25, Checkov 13/25).

## Kubernetes Goat (E1) — done

- Source: https://github.com/madhuakula/kubernetes-goat at commit `723a0db478f050d173d23b4ce5044b65bce0bdd0`, fetched by
  `scripts/fetch_lab_tools.py` into `.tools/external/kubernetes-goat` (not committed).
- Labels: `kubernetes-goat/labels.json` (76 verdicts on the 11 manifest files that `setup-kubernetes-goat.sh` applies;
  the `metadata-db` Helm chart is excluded because it needs rendering), written on 2026-12-14 at 18:31:24 UTC from the
  manifests and the rule text, before the scanner or Kubescape ran on Goat; frozen by `labels.sha256`.
- `kubernetes-goat/labels-v2.json` changes one verdict (goat-022, K8S-04) after K8S-04 version 2 also counts init containers;
  version 1 is unchanged and now gives 75/76.
- Offline: `cspm labels --labels lab/external/kubernetes-goat/labels-v2.json --root .tools/external/kubernetes-goat` → 76/76.
- Live: `scripts/kind_lab.py up` creates the objects in a local kind cluster with a `pods: 0` quota in every Goat
  namespace first (no Goat container runs, no Goat image is pulled); the scanner's ServiceAccount has list/get only →
  76/76 (`benchmarks/results/goat-labels-live.md`).
- Kubescape v4.0.21 on the same 11 files: `benchmarks/compare_kubescape.py` → `benchmarks/results/goat-kubescape.md`.
