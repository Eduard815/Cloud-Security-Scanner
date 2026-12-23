# TerraGoat: cspm and Checkov against the same labels

Labels `terragoat-labels-v1` (written 2026-12-15T19:46:25+00:00, before either tool ran on TerraGoat; same author as the cspm rules), TerraGoat `729f8da62c6a` `terraform/aws`, Checkov 3.4.15, cspm `bundle-e0dd0f2ade8b`, baseline `benchmarks/checkov-comparison-baseline.json`.

cspm: static plan of the HCL (terraform cannot plan TerraGoat without an AWS account); Checkov: the HCL.

| tool | labels | agreement | TP | FP | FN | precision | recall |
|---|---|---|---|---|---|---|---|
| cspm | 15 | 12/15 | 7 | 0 | 2 | 1.000 | 0.778 |
| checkov | 15 | 7/15 | 7 | 3 | 2 | 0.700 | 0.778 |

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

A label of UNKNOWN means the code alone does not decide (an account-level default does, or a policy, permission or URL may be managed outside the code); Checkov has no UNKNOWN state.
