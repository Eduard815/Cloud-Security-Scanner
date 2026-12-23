# TerraGoat: cspm and Checkov against the same labels

Labels `terragoat-labels-v2` (written 2026-12-16T00:24:27+00:00, before either tool ran on TerraGoat; same author as the cspm rules), TerraGoat `729f8da62c6a` `terraform/aws`, Checkov 3.4.15, cspm `bundle-e0dd0f2ade8b`, baseline `benchmarks/checkov-comparison-baseline.json`.

cspm: static plan of the HCL (terraform cannot plan TerraGoat without an AWS account); Checkov: the HCL.

| tool | labels | agreement | TP | FP | FN | precision | recall |
|---|---|---|---|---|---|---|---|
| cspm | 25 | 22/25 | 13 | 0 | 2 | 1.000 | 0.867 |
| checkov | 25 | 13/25 | 13 | 3 | 2 | 0.812 | 0.867 |

| case | resource | rule | label | cspm | Checkov |
|---|---|---|---|---|---|
| tg-001 | `aws_db_instance.default` | RDS-01 (CKV_AWS_17) | FAIL | FAIL | FAIL |
| tg-002 | `aws_db_instance.default` | RDS-02 (CKV_AWS_16) | FAIL | FAIL | FAIL |
| tg-003 | `aws_db_instance.default` | RDS-03 (CKV_AWS_133) | FAIL | FAIL | FAIL |
| tg-004 | `aws_db_instance.default` | RDS-04 (CKV_AWS_293) | FAIL | UNKNOWN | FAIL |
| tg-005 | `aws_security_group.web-node` | EC2-04 (CKV_AWS_24+CKV_AWS_25+CKV_AWS_260) | FAIL | FAIL | FAIL |
| tg-006 | `aws_security_group.web-node` | EC2-05 (CKV_AWS_23) | FAIL | FAIL | FAIL |
| tg-007 | `aws_security_group.default` | EC2-04 (CKV_AWS_24+CKV_AWS_25+CKV_AWS_260) | PASS | UNKNOWN | NO_RESULT |
| tg-008 | `aws_security_group.default` | EC2-05 (CKV_AWS_23) | FAIL | UNKNOWN | FAIL |
| tg-009 | `aws_ebs_volume.web_host_storage` | EC2-03 (CKV_AWS_3) | UNKNOWN | UNKNOWN | FAIL |
| tg-010 | `aws_instance.web_host` | EC2-02 (CKV_AWS_79) | UNKNOWN | UNKNOWN | FAIL |
| tg-011 | `aws_instance.db_app` | EC2-02 (CKV_AWS_79) | UNKNOWN | UNKNOWN | FAIL |
| tg-012 | `aws_instance.web_host` | EC2-01 (CKV_AWS_88) | FAIL | FAIL | NO_RESULT |
| tg-013 | `aws_instance.db_app` | EC2-01 (CKV_AWS_88) | FAIL | FAIL | NO_RESULT |
| tg-014 | `aws_iam_role.ec2role` | IAM-01 (CKV_AWS_62) | PASS | PASS | NO_RESULT |
| tg-015 | `aws_iam_role.iam_for_lambda` | IAM-01 (CKV_AWS_62) | PASS | PASS | NO_RESULT |
| tg-016 | `aws_kms_key.logs_key` | KMS-01 (CKV_AWS_7) | FAIL | FAIL | FAIL |
| tg-017 | `aws_kms_key.logs_key` | KMS-02 (CKV_AWS_33) | PASS | PASS | NO_RESULT |
| tg-018 | `aws_ecr_repository.repository` | ECR-01 (CKV_AWS_163) | FAIL | FAIL | FAIL |
| tg-019 | `aws_ecr_repository.repository` | ECR-02 (CKV_AWS_51) | FAIL | FAIL | FAIL |
| tg-020 | `aws_ecr_repository.repository` | ECR-03 (CKV_AWS_32) | UNKNOWN | UNKNOWN | NO_RESULT |
| tg-021 | `aws_eks_cluster.eks_cluster` | EKS-01 (CKV_AWS_38+CKV_AWS_39) | FAIL | FAIL | FAIL |
| tg-022 | `aws_eks_cluster.eks_cluster` | EKS-02 (CKV_AWS_58) | FAIL | FAIL | FAIL |
| tg-023 | `aws_eks_cluster.eks_cluster` | EKS-03 (CKV_AWS_37) | FAIL | FAIL | FAIL |
| tg-024 | `aws_lambda_function.analysis_lambda` | LAMBDA-01 (CKV_AWS_301) | UNKNOWN | UNKNOWN | NO_RESULT |
| tg-025 | `aws_lambda_function.analysis_lambda` | LAMBDA-02 (CKV_AWS_258) | UNKNOWN | UNKNOWN | NO_RESULT |

A label of UNKNOWN means the code alone does not decide (an account-level default does, or a policy, permission or URL may be managed outside the code); Checkov has no UNKNOWN state.
