# cspm AWS rules against Checkov's own test cases

Independent labels: the passing/failing resources of Checkov's tests (bridgecrewio/checkov@cff67cf3, release 3.4.15),
planned offline with terraform 1.9.8 and hashicorp/aws 5.80.0 from the local mirror, scanned with
`benchmarks/checkov-comparison-baseline.json` (everything declared private, deletion protection everywhere).

Overall: 228 labelled resources, 180 evaluated by the equivalent cspm rule, agreement 145/180, TP 64, FP 6, FN 29, precision 0.914, recall 0.688; 48 not evaluated by cspm (resource types it does not read for that rule), 45 UNKNOWN.

Disagreements by category: Checkov judgement 3, cspm UNKNOWN by design 14, cspm stricter 4, definition 3, documented default 2, invalid fixture 7, not modelled 36, static plan 14.

| cspm | Checkov check | labelled | evaluated | agreement | TP | FP | FN | not evaluated | UNKNOWN |
|---|---|---|---|---|---|---|---|---|---|
| EC2-01 | CKV_AWS_88 EC2PublicIP | 18 | 3 | 3/3 | 1 | 0 | 0 | 15 | 1 |
| EC2-02 | CKV_AWS_79 IMDSv1Disabled | 8 | 4 | 3/4 | 1 | 0 | 1 | 4 | 2 |
| EC2-03 | CKV_AWS_3 EBSEncryption | 3 | 3 | 1/3 | 0 | 0 | 2 | 0 | 3 |
| EC2-04 | CKV_AWS_24 SecurityGroupUnrestrictedIngress22 | 24 | 16 | 13/16 | 5 | 2 | 1 | 8 | 4 |
| EC2-04 | CKV_AWS_25 SecurityGroupUnrestrictedIngress3389 | 6 | 3 | 2/3 | 2 | 1 | 0 | 3 | 0 |
| EC2-04 | CKV_AWS_260 SecurityGroupUnrestrictedIngress80 | 21 | 13 | 12/13 | 5 | 1 | 0 | 8 | 4 |
| EC2-05 | CKV_AWS_23 SecurityGroupRuleDescription | 7 | 3 | 3/3 | 1 | 0 | 0 | 4 | 0 |
| RDS-02 | CKV_AWS_16 RDSEncryption | 3 | 3 | 1/3 | 0 | 0 | 2 | 0 | 2 |
| RDS-03 | CKV_AWS_133 DBInstanceBackupRetentionPeriod | 8 | 4 | 3/4 | 1 | 0 | 1 | 4 | 1 |
| RDS-04 | CKV_AWS_293 RDSInstanceDeletionProtection | 3 | 3 | 2/3 | 1 | 0 | 1 | 0 | 1 |
| IAM-01 | CKV_AWS_62 IAMAdminPolicyDocument | 8 | 6 | 5/6 | 3 | 0 | 1 | 2 | 0 |
| KMS-01 | CKV_AWS_7 KMSRotation | 6 | 6 | 6/6 | 4 | 0 | 0 | 0 | 0 |
| KMS-02 | CKV_AWS_33 KMSKeyWildcardPrincipal | 10 | 10 | 7/10 | 2 | 0 | 3 | 0 | 1 |
| LAMBDA-01 | CKV_AWS_301 LambdaFunctionIsNotPublic | 2 | 2 | 1/2 | 0 | 0 | 1 | 0 | 0 |
| LAMBDA-02 | CKV_AWS_258 LambdaFunctionURLAuth | 2 | 2 | 2/2 | 1 | 0 | 0 | 0 | 0 |
| SQS-01 | CKV_AWS_168 SQSQueuePolicyAnyPrincipal | 12 | 12 | 4/12 | 0 | 0 | 8 | 0 | 12 |
| SQS-02 | CKV_AWS_27 SQSQueueEncryption | 6 | 6 | 4/6 | 1 | 0 | 2 | 0 | 1 |
| SNS-01 | CKV_AWS_26 SNSTopicEncryption | 2 | 2 | 2/2 | 1 | 0 | 0 | 0 | 0 |
| SNS-02 | CKV_AWS_169 SNSTopicPolicyAnyPrincipal | 7 | 7 | 3/7 | 0 | 0 | 4 | 0 | 7 |
| ELB-02 | CKV_AWS_131 ALBDropHttpHeaders | 6 | 6 | 6/6 | 4 | 0 | 0 | 0 | 0 |
| ELB-03 | CKV_AWS_91 ELBv2AccessLogs | 8 | 8 | 8/8 | 6 | 0 | 0 | 0 | 0 |
| ECR-02 | CKV_AWS_51 ECRImmutableTags | 3 | 3 | 3/3 | 2 | 0 | 0 | 0 | 0 |
| ECR-03 | CKV_AWS_32 ECRPolicy | 8 | 8 | 7/8 | 2 | 1 | 0 | 0 | 3 |
| EKS-01 | CKV_AWS_38 EKSPublicAccessCIDR | 5 | 5 | 5/5 | 3 | 0 | 0 | 0 | 1 |
| EKS-01 | CKV_AWS_39 EKSPublicAccess | 3 | 3 | 2/3 | 1 | 0 | 1 | 0 | 2 |
| EKS-03 | CKV_AWS_37 EKSControlPlaneLogging | 4 | 4 | 4/4 | 2 | 0 | 0 | 0 | 0 |
| EC2-08 | CKV_AWS_106 EBSDefaultEncryption | 4 | 4 | 4/4 | 1 | 0 | 0 | 0 | 0 |
| S3-01 | CKV_AWS_53 S3BlockPublicACLs | 2 | 2 | 2/2 | 1 | 0 | 0 | 0 | 0 |
| S3-01 | CKV_AWS_54 S3BlockPublicPolicy | 2 | 2 | 2/2 | 1 | 0 | 0 | 0 | 0 |
| S3-01 | CKV_AWS_55 S3IgnorePublicACLs | 2 | 2 | 2/2 | 1 | 0 | 0 | 0 | 0 |
| S3-01 | CKV_AWS_56 S3RestrictPublicBuckets | 2 | 2 | 2/2 | 1 | 0 | 0 | 0 | 0 |
| DDB-01 | CKV_AWS_28 DynamodbRecovery | 2 | 2 | 2/2 | 1 | 0 | 0 | 0 | 0 |
| ECR-01 | CKV_AWS_163 ECRImageScanning | 2 | 2 | 2/2 | 1 | 0 | 0 | 0 | 0 |
| EKS-02 | CKV_AWS_58 EKSSecretsEncryption | 3 | 3 | 2/3 | 1 | 0 | 1 | 0 | 0 |
| CF-01 | CKV_AWS_34 CloudfrontDistributionEncryption | 2 | 2 | 2/2 | 1 | 0 | 0 | 0 | 0 |
| IAM-07 | CKV_AWS_10 PasswordPolicyLength | 3 | 3 | 2/3 | 2 | 1 | 0 | 0 | 0 |
| IAM-07 | CKV_AWS_13 PasswordPolicyReuse | 3 | 3 | 3/3 | 2 | 0 | 0 | 0 | 0 |
| ELB-01 | CKV_AWS_2 ALBListenerHTTPS | 8 | 8 | 8/8 | 2 | 0 | 0 | 0 | 0 |

How each case was planned: CKV_AWS_88 static plan (terraform: terraform plan: An argument named "name" is not expected her); CKV_AWS_79 static plan (terraform: terraform plan: "instance_type": one of `instance_type,launc); CKV_AWS_3 static plan (terraform: terraform plan: access, specifying the resource name.); CKV_AWS_24 static plan (terraform: terraform plan: A managed resource "aws_vpc" "main" has not ); CKV_AWS_25 static plan (terraform: terraform plan: the root module.); CKV_AWS_260 static plan (terraform: terraform plan: the root module.); CKV_AWS_23 static plan (terraform: terraform plan: the root module.); CKV_AWS_16 static plan (terraform: terraform plan: access, specifying the resource name.); CKV_AWS_133 static plan (terraform: terraform plan: "backup_retention_period" {} block.); CKV_AWS_293 static plan (terraform: terraform plan: An argument named "preferred_backup_window" ); CKV_AWS_62 static plan (terraform: terraform plan: declared in the root module.); CKV_AWS_7 static plan (terraform: terraform init: main.tf:20,1-34. Resource names must be uniq); CKV_AWS_33 static plan (terraform: terraform plan:   25: POLICY); CKV_AWS_301 static plan (terraform: terraform plan: The argument "role" is required, but no defi); 2 child resources each given their own parent stub; CKV_AWS_258 static plan (terraform: terraform plan: The argument "role" is required, but no defi); 2 child resources each given their own parent stub; CKV_AWS_168 static plan (terraform: terraform plan: declared in the root module.); 8 child resources each given their own parent stub; CKV_AWS_27 static plan (terraform: terraform plan: "sqs_managed_sse_enabled": conflicts with km); CKV_AWS_26 terraform plan; CKV_AWS_169 static plan (terraform: terraform plan: module.); 8 child resources each given their own parent stub; CKV_AWS_131 static plan (terraform: terraform plan: variable can be declared with a variable "su); CKV_AWS_91 static plan (terraform: terraform plan: variable can be declared with a variable "su); CKV_AWS_51 terraform plan; CKV_AWS_32 static plan (terraform: terraform plan: A local value with the name "org_ids" has no); 8 child resources each given their own parent stub; CKV_AWS_38 static plan (terraform: terraform plan:   49:   role_arn = "aws_iam_role.arn"); CKV_AWS_39 static plan (terraform: terraform plan: access, specifying the resource name.); CKV_AWS_37 static plan (terraform: terraform plan: At least 1 "vpc_config" blocks are required.); CKV_AWS_106 terraform plan; CKV_AWS_53 terraform plan (synthesized from inline cases); CKV_AWS_54 terraform plan (synthesized from inline cases); CKV_AWS_55 terraform plan (synthesized from inline cases); CKV_AWS_56 terraform plan (synthesized from inline cases); CKV_AWS_28 terraform plan (synthesized from inline cases); CKV_AWS_163 terraform plan (synthesized from inline cases); CKV_AWS_58 static plan of the synthesized cases (terraform: terraform plan: only 0 declared.); CKV_AWS_34 terraform plan (synthesized from inline cases); CKV_AWS_10 terraform plan (synthesized from inline cases); CKV_AWS_13 terraform plan (synthesized from inline cases); CKV_AWS_2 static plan of the synthesized cases (terraform: terraform plan: "subnet_mapping": one of `subnet_mapping,sub).

## Disagreements

- CKV_AWS_88 `aws_instance.public_foreach["key1"]` (EC2-01): Checkov FAIL, cspm NOT_EVALUATED — **static plan**: count/for_each or module instance: a static plan cannot expand it (a real plan lists every instance)
- CKV_AWS_88 `aws_instance.public_foreach["key2"]` (EC2-01): Checkov PASS, cspm NOT_EVALUATED — **static plan**: count/for_each or module instance: a static plan cannot expand it (a real plan lists every instance)
- CKV_AWS_88 `aws_instance.public_foreach_loop["key3"]` (EC2-01): Checkov FAIL, cspm NOT_EVALUATED — **static plan**: count/for_each or module instance: a static plan cannot expand it (a real plan lists every instance)
- CKV_AWS_88 `aws_instance.public_foreach_loop["key4"]` (EC2-01): Checkov FAIL, cspm NOT_EVALUATED — **static plan**: count/for_each or module instance: a static plan cannot expand it (a real plan lists every instance)
- CKV_AWS_88 `aws_instance.public_foreach_loop_list["k"]` (EC2-01): Checkov PASS, cspm NOT_EVALUATED — **static plan**: count/for_each or module instance: a static plan cannot expand it (a real plan lists every instance)
- CKV_AWS_88 `aws_instance.public_foreach_loop_list["v"]` (EC2-01): Checkov PASS, cspm NOT_EVALUATED — **static plan**: count/for_each or module instance: a static plan cannot expand it (a real plan lists every instance)
- CKV_AWS_88 `aws_instance.public_foreach_loop_list_of_dicts["private"]` (EC2-01): Checkov PASS, cspm NOT_EVALUATED — **static plan**: count/for_each or module instance: a static plan cannot expand it (a real plan lists every instance)
- CKV_AWS_88 `aws_instance.public_foreach_loop_list_of_dicts["public"]` (EC2-01): Checkov FAIL, cspm NOT_EVALUATED — **static plan**: count/for_each or module instance: a static plan cannot expand it (a real plan lists every instance)
- CKV_AWS_88 `aws_launch_template.default` (EC2-01): Checkov PASS, cspm NOT_EVALUATED — **not modelled**: cspm does not evaluate aws_launch_template for EC2-01
- CKV_AWS_88 `aws_launch_template.private` (EC2-01): Checkov PASS, cspm NOT_EVALUATED — **not modelled**: cspm does not evaluate aws_launch_template for EC2-01
- CKV_AWS_88 `aws_launch_template.public` (EC2-01): Checkov FAIL, cspm NOT_EVALUATED — **not modelled**: cspm does not evaluate aws_launch_template for EC2-01
- CKV_AWS_88 `module.s3_module["a"].aws_instance.poc_modules_foreach["key1"]` (EC2-01): Checkov FAIL, cspm NOT_EVALUATED — **static plan**: count/for_each or module instance: a static plan cannot expand it (a real plan lists every instance)
- CKV_AWS_88 `module.s3_module["a"].aws_instance.poc_modules_foreach["key2"]` (EC2-01): Checkov PASS, cspm NOT_EVALUATED — **static plan**: count/for_each or module instance: a static plan cannot expand it (a real plan lists every instance)
- CKV_AWS_88 `module.s3_module["b"].aws_instance.poc_modules_foreach["key1"]` (EC2-01): Checkov FAIL, cspm NOT_EVALUATED — **static plan**: count/for_each or module instance: a static plan cannot expand it (a real plan lists every instance)
- CKV_AWS_88 `module.s3_module["b"].aws_instance.poc_modules_foreach["key2"]` (EC2-01): Checkov PASS, cspm NOT_EVALUATED — **static plan**: count/for_each or module instance: a static plan cannot expand it (a real plan lists every instance)
- CKV_AWS_79 `aws_instance.defaults` (EC2-02): Checkov FAIL, cspm UNKNOWN — **cspm UNKNOWN by design**: no metadata_options: IMDSv2 is then decided by the AMI (ImdsSupport) and the account-level IMDS default, not by the code
- CKV_AWS_79 `aws_launch_configuration.optional_lc` (EC2-02): Checkov FAIL, cspm NOT_EVALUATED — **not modelled**: cspm does not evaluate aws_launch_configuration for EC2-02
- CKV_AWS_79 `aws_launch_configuration.required_lc` (EC2-02): Checkov PASS, cspm NOT_EVALUATED — **not modelled**: cspm does not evaluate aws_launch_configuration for EC2-02
- CKV_AWS_79 `aws_launch_template.default_lt` (EC2-02): Checkov FAIL, cspm NOT_EVALUATED — **not modelled**: cspm does not evaluate aws_launch_template for EC2-02
- CKV_AWS_79 `aws_launch_template.optional_lt` (EC2-02): Checkov FAIL, cspm NOT_EVALUATED — **not modelled**: cspm does not evaluate aws_launch_template for EC2-02
- CKV_AWS_3 `aws_ebs_volume.default` (EC2-03): Checkov FAIL, cspm UNKNOWN — **cspm UNKNOWN by design**: no `encrypted`: the result depends on the account-level EBS encryption-by-default setting
- CKV_AWS_3 `aws_ebs_volume.disabled` (EC2-03): Checkov FAIL, cspm UNKNOWN — **invalid fixture**: fixture is not valid Terraform: `False` is not an HCL literal (terraform rejects it); Checkov reads it as false, cspm cannot know the value
- CKV_AWS_24 `aws_security_group.not_self` (EC2-04): Checkov FAIL, cspm PASS — **Checkov judgement**: the ingress rule has no source (no CIDR, no group, self = false), so it admits no traffic; Checkov counts it as open
- CKV_AWS_24 `aws_security_group.pass` (EC2-04): Checkov PASS, cspm FAIL — **cspm stricter**: 0.0.0.0/0 on port 222: EC2-04 flags any port open to a CIDR outside the approved list; CKV_AWS_24 checks port 22 only
- CKV_AWS_24 `aws_security_group.pass_self2` (EC2-04): Checkov PASS, cspm FAIL — **Checkov judgement**: the rule admits 0.0.0.0/0 on every port and also sets self = true; Checkov passes it because of self, cspm fails it on the open CIDR
- CKV_AWS_24 `aws_security_group_rule.fail` (EC2-04): Checkov FAIL, cspm NOT_EVALUATED — **not modelled**: standalone rule attached to a security group not declared in the fixture (cspm judges the group)
- CKV_AWS_24 `aws_security_group_rule.pass` (EC2-04): Checkov PASS, cspm NOT_EVALUATED — **not modelled**: standalone rule attached to a security group not declared in the fixture (cspm judges the group)
- CKV_AWS_24 `aws_security_group_rule.pass2` (EC2-04): Checkov PASS, cspm NOT_EVALUATED — **not modelled**: standalone rule attached to a security group not declared in the fixture (cspm judges the group)
- CKV_AWS_24 `aws_security_group_rule.pass3` (EC2-04): Checkov PASS, cspm NOT_EVALUATED — **not modelled**: standalone rule attached to a security group not declared in the fixture (cspm judges the group)
- CKV_AWS_24 `aws_security_group_rule.pass4` (EC2-04): Checkov PASS, cspm NOT_EVALUATED — **not modelled**: standalone rule attached to a security group not declared in the fixture (cspm judges the group)
- CKV_AWS_24 `aws_vpc_security_group_ingress_rule.fail` (EC2-04): Checkov FAIL, cspm NOT_EVALUATED — **not modelled**: standalone rule attached to a security group not declared in the fixture (cspm judges the group)
- CKV_AWS_24 `aws_vpc_security_group_ingress_rule.fail2` (EC2-04): Checkov FAIL, cspm NOT_EVALUATED — **not modelled**: standalone rule attached to a security group not declared in the fixture (cspm judges the group)
- CKV_AWS_24 `aws_vpc_security_group_ingress_rule.pass` (EC2-04): Checkov PASS, cspm NOT_EVALUATED — **not modelled**: standalone rule attached to a security group not declared in the fixture (cspm judges the group)
- CKV_AWS_25 `aws_security_group.pass` (EC2-04): Checkov PASS, cspm FAIL — **cspm stricter**: 0.0.0.0/0 on another port: EC2-04 flags any port; CKV_AWS_25 checks 3389 only
- CKV_AWS_25 `aws_security_group_rule.fail` (EC2-04): Checkov FAIL, cspm NOT_EVALUATED — **not modelled**: standalone rule attached to a security group not declared in the fixture (cspm judges the group)
- CKV_AWS_25 `aws_security_group_rule.pass` (EC2-04): Checkov PASS, cspm NOT_EVALUATED — **not modelled**: standalone rule attached to a security group not declared in the fixture (cspm judges the group)
- CKV_AWS_25 `aws_vpc_security_group_ingress_rule.pass` (EC2-04): Checkov PASS, cspm NOT_EVALUATED — **not modelled**: standalone rule attached to a security group not declared in the fixture (cspm judges the group)
- CKV_AWS_260 `aws_security_group.pass` (EC2-04): Checkov PASS, cspm FAIL — **cspm stricter**: 0.0.0.0/0 on another port: EC2-04 flags any port; CKV_AWS_260 checks 80 only
- CKV_AWS_260 `aws_security_group_rule.fail` (EC2-04): Checkov FAIL, cspm NOT_EVALUATED — **not modelled**: standalone rule attached to a security group not declared in the fixture (cspm judges the group)
- CKV_AWS_260 `aws_security_group_rule.pass` (EC2-04): Checkov PASS, cspm NOT_EVALUATED — **not modelled**: standalone rule attached to a security group not declared in the fixture (cspm judges the group)
- CKV_AWS_260 `aws_security_group_rule.pass2` (EC2-04): Checkov PASS, cspm NOT_EVALUATED — **not modelled**: standalone rule attached to a security group not declared in the fixture (cspm judges the group)
- CKV_AWS_260 `aws_security_group_rule.pass3` (EC2-04): Checkov PASS, cspm NOT_EVALUATED — **not modelled**: standalone rule attached to a security group not declared in the fixture (cspm judges the group)
- CKV_AWS_260 `aws_vpc_security_group_ingress_rule.fail` (EC2-04): Checkov FAIL, cspm NOT_EVALUATED — **not modelled**: standalone rule attached to a security group not declared in the fixture (cspm judges the group)
- CKV_AWS_260 `aws_vpc_security_group_ingress_rule.fail2` (EC2-04): Checkov FAIL, cspm NOT_EVALUATED — **not modelled**: standalone rule attached to a security group not declared in the fixture (cspm judges the group)
- CKV_AWS_260 `aws_vpc_security_group_ingress_rule.pass` (EC2-04): Checkov PASS, cspm NOT_EVALUATED — **not modelled**: standalone rule attached to a security group not declared in the fixture (cspm judges the group)
- CKV_AWS_260 `aws_vpc_security_group_ingress_rule.pass_prefix_list` (EC2-04): Checkov PASS, cspm NOT_EVALUATED — **not modelled**: standalone rule attached to a security group not declared in the fixture (cspm judges the group)
- CKV_AWS_23 `aws_security_group_rule.fail` (EC2-05): Checkov FAIL, cspm NOT_EVALUATED — **not modelled**: standalone rule attached to a security group not declared in the fixture (cspm judges the group)
- CKV_AWS_23 `aws_security_group_rule.pass` (EC2-05): Checkov PASS, cspm NOT_EVALUATED — **not modelled**: standalone rule attached to a security group not declared in the fixture (cspm judges the group)
- CKV_AWS_23 `aws_vpc_security_group_ingress_rule.fail` (EC2-05): Checkov FAIL, cspm NOT_EVALUATED — **not modelled**: cspm does not evaluate aws_vpc_security_group_ingress_rule for EC2-05
- CKV_AWS_23 `aws_vpc_security_group_ingress_rule.pass` (EC2-05): Checkov PASS, cspm NOT_EVALUATED — **not modelled**: cspm does not evaluate aws_vpc_security_group_ingress_rule for EC2-05
- CKV_AWS_16 `aws_db_instance.default` (RDS-02): Checkov FAIL, cspm UNKNOWN — **static plan**: static plan: the attribute is absent from the code and no provider schema is applied; a real terraform plan would carry the provider default (false), which cspm would read
- CKV_AWS_16 `aws_db_instance.disabled` (RDS-02): Checkov FAIL, cspm UNKNOWN — **invalid fixture**: fixture is not valid Terraform: `False` is not an HCL literal (terraform rejects it); Checkov reads it as false, cspm cannot know the value
- CKV_AWS_133 `aws_db_instance.fail` (RDS-03): Checkov FAIL, cspm PASS — **definition**: 36 days is above the AWS maximum of 35 (an invalid value); cspm checks only the baseline minimum
- CKV_AWS_133 `aws_rds_cluster.fail` (RDS-03): Checkov FAIL, cspm NOT_EVALUATED — **not modelled**: cspm does not evaluate aws_rds_cluster for RDS-03
- CKV_AWS_133 `aws_rds_cluster.fail2` (RDS-03): Checkov FAIL, cspm NOT_EVALUATED — **not modelled**: cspm does not evaluate aws_rds_cluster for RDS-03
- CKV_AWS_133 `aws_rds_cluster.pass` (RDS-03): Checkov PASS, cspm NOT_EVALUATED — **not modelled**: cspm does not evaluate aws_rds_cluster for RDS-03
- CKV_AWS_133 `aws_rds_cluster.pass2` (RDS-03): Checkov PASS, cspm NOT_EVALUATED — **not modelled**: cspm does not evaluate aws_rds_cluster for RDS-03
- CKV_AWS_293 `aws_db_instance.fail2` (RDS-04): Checkov FAIL, cspm UNKNOWN — **static plan**: static plan: the attribute is absent from the code and no provider schema is applied; a real terraform plan would carry the provider default (false), which cspm would read
- CKV_AWS_62 `aws_iam_policy.fail4` (IAM-01): Checkov FAIL, cspm PASS — **invalid fixture**: the statement has no Effect, which IAM rejects; Checkov treats it as Allow (its own comment: 'not actually valid')
- CKV_AWS_62 `aws_ssoadmin_permission_set_inline_policy.fail1` (IAM-01): Checkov FAIL, cspm NOT_EVALUATED — **not modelled**: cspm does not evaluate aws_ssoadmin_permission_set_inline_policy for IAM-01
- CKV_AWS_62 `aws_ssoadmin_permission_set_inline_policy.pass1` (IAM-01): Checkov PASS, cspm NOT_EVALUATED — **not modelled**: cspm does not evaluate aws_ssoadmin_permission_set_inline_policy for IAM-01
- CKV_AWS_33 `aws_kms_key.fail_0` (KMS-02): Checkov FAIL, cspm UNKNOWN — **invalid fixture**: the key policy is not valid JSON (trailing comma before ]); KMS rejects it, cspm records a parse error and stays UNKNOWN
- CKV_AWS_33 `aws_kms_key.fail_1` (KMS-02): Checkov FAIL, cspm PASS — **invalid fixture**: "Principal": ["foo","*"] is not valid policy grammar (Principal is "*" or an object); KMS rejects it, cspm finds no principal
- CKV_AWS_33 `aws_kms_key.fail_3` (KMS-02): Checkov FAIL, cspm PASS — **invalid fixture**: same invalid Principal list as fail_1
- CKV_AWS_301 `aws_lambda_permission.fail` (LAMBDA-01): Checkov FAIL, cspm PASS — **Checkov judgement**: principal "*" limited by source_arn: only that event rule can invoke, which AWS (IAM Access Analyzer) does not count as public; Checkov fails any "*"
- CKV_AWS_168 `aws_sqs_queue.aq2` (SQS-01): Checkov FAIL, cspm UNKNOWN — **cspm UNKNOWN by design**: the policy interpolates another resource's attribute (${...arn}), so the whole policy text is known only after apply; cspm does not guess it, Checkov reads the template
- CKV_AWS_168 `aws_sqs_queue.aq3` (SQS-01): Checkov FAIL, cspm UNKNOWN — **cspm UNKNOWN by design**: the policy interpolates another resource's attribute (${...arn}), so the whole policy text is known only after apply; cspm does not guess it, Checkov reads the template
- CKV_AWS_168 `aws_sqs_queue.aq4` (SQS-01): Checkov FAIL, cspm UNKNOWN — **cspm UNKNOWN by design**: the policy interpolates another resource's attribute (${...arn}), so the whole policy text is known only after apply; cspm does not guess it, Checkov reads the template
- CKV_AWS_168 `aws_sqs_queue.aq5` (SQS-01): Checkov FAIL, cspm UNKNOWN — **cspm UNKNOWN by design**: the policy interpolates another resource's attribute (${...arn}), so the whole policy text is known only after apply; cspm does not guess it, Checkov reads the template
- CKV_AWS_168 `aws_sqs_queue_policy.q2` (SQS-01): Checkov FAIL, cspm UNKNOWN — **cspm UNKNOWN by design**: the policy interpolates another resource's attribute (${...arn}), so the whole policy text is known only after apply; cspm does not guess it, Checkov reads the template
- CKV_AWS_168 `aws_sqs_queue_policy.q3` (SQS-01): Checkov FAIL, cspm UNKNOWN — **cspm UNKNOWN by design**: the policy interpolates another resource's attribute (${...arn}), so the whole policy text is known only after apply; cspm does not guess it, Checkov reads the template
- CKV_AWS_168 `aws_sqs_queue_policy.q4` (SQS-01): Checkov FAIL, cspm UNKNOWN — **cspm UNKNOWN by design**: the policy interpolates another resource's attribute (${...arn}), so the whole policy text is known only after apply; cspm does not guess it, Checkov reads the template
- CKV_AWS_168 `aws_sqs_queue_policy.q5` (SQS-01): Checkov FAIL, cspm UNKNOWN — **cspm UNKNOWN by design**: the policy interpolates another resource's attribute (${...arn}), so the whole policy text is known only after apply; cspm does not guess it, Checkov reads the template
- CKV_AWS_27 `aws_sqs_queue.fail` (SQS-02): Checkov FAIL, cspm PASS — **documented default**: no encryption argument: SQS enables SSE-SQS by default for new queues (since 2022), which cspm records as derived (MEDIUM); Checkov assumes no encryption
- CKV_AWS_27 `aws_sqs_queue.fail2` (SQS-02): Checkov FAIL, cspm PASS — **documented default**: kms_master_key_id = "" and no SSE setting: SSE-SQS default applies, as for fail
- CKV_AWS_169 `aws_sns_topic_policy.sns_tp2` (SNS-02): Checkov FAIL, cspm UNKNOWN — **cspm UNKNOWN by design**: the policy interpolates another resource's attribute (${...arn}), so the whole policy text is known only after apply; cspm does not guess it, Checkov reads the template
- CKV_AWS_169 `aws_sns_topic_policy.sns_tp3` (SNS-02): Checkov FAIL, cspm UNKNOWN — **cspm UNKNOWN by design**: the policy interpolates another resource's attribute (${...arn}), so the whole policy text is known only after apply; cspm does not guess it, Checkov reads the template
- CKV_AWS_169 `aws_sns_topic_policy.sns_tp4` (SNS-02): Checkov FAIL, cspm UNKNOWN — **cspm UNKNOWN by design**: the policy interpolates another resource's attribute (${...arn}), so the whole policy text is known only after apply; cspm does not guess it, Checkov reads the template
- CKV_AWS_169 `aws_sns_topic_policy.sns_tp5` (SNS-02): Checkov FAIL, cspm UNKNOWN — **cspm UNKNOWN by design**: the policy interpolates another resource's attribute (${...arn}), so the whole policy text is known only after apply; cspm does not guess it, Checkov reads the template
- CKV_AWS_32 `aws_ecr_repository_policy.pass_conditional` (ECR-03): Checkov PASS, cspm FAIL — **cspm stricter**: ForAllValues:StringEquals on the single-valued aws:PrincipalOrgID is true when the key is absent, so an anonymous caller passes it (IAM User Guide); Checkov counts it as a restriction
- CKV_AWS_39 `aws_eks_cluster.enabled` (EKS-01): Checkov FAIL, cspm UNKNOWN — **invalid fixture**: endpoint_public_access = True: `True` is not an HCL literal, cspm cannot know the value
- CKV_AWS_58 `aws_eks_cluster.test_failure` (EKS-02): Checkov FAIL, cspm PASS — **definition**: a customer-managed KMS key is configured but resources is empty: EKS now encrypts all Kubernetes API data, so the resources list no longer selects what is encrypted (AWS SDK deprecation note); Checkov still requires "secrets" in it
- CKV_AWS_10 `aws_iam_account_password_policy.test_success` (IAM-07): Checkov PASS, cspm FAIL — **definition**: IAM-07 also requires reuse prevention (24, CIS 1.9), unset here (IAM default 0); CKV_AWS_10 checks the length only
