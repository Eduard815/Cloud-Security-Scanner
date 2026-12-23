# AWS coverage and minimal read-only permissions

The collector (`internal/collect/aws`) calls exactly the operations below, through the
official SDK endpoints, with the default credential chain (SSO/CLI profile or a temporary
role). It never reads object contents, secrets, logs or workload data, and it never writes.
The client interfaces in `internal/collect/aws/clients.go` contain only these methods,
so a write call cannot be compiled into the collector.

| Service (collector) | Scope | API operation | IAM action | Canonical fields | "Not found" handling |
|---|---|---|---|---|---|
| STS | global | GetCallerIdentity | (always allowed) | account check before collecting | — |
| EC2 (`aws.ec2`) | region | DescribeInstances | ec2:DescribeInstances | public IP, IMDS options, subnet/VPC/SG/profile links, tags | — |
| | region | DescribeVolumes | ec2:DescribeVolumes | encrypted, attachments, tags | — |
| | region | DescribeSecurityGroups | ec2:DescribeSecurityGroups | one rule per CIDR/source with its description | — |
| | region | DescribeSubnets / DescribeVpcs | ec2:DescribeSubnets, ec2:DescribeVpcs | map_public_ip_on_launch, is_default, links | — |
| | region | DescribeRouteTables / DescribeInternetGateways | ec2:DescribeRouteTables, ec2:DescribeInternetGateways | routes (target type only), attachments | — |
| | region | DescribeNetworkAcls / DescribeNetworkInterfaces | ec2:DescribeNetworkAcls, ec2:DescribeNetworkInterfaces | entries; public IP association, links | — |
| S3 (`aws.s3`) | global | ListBuckets | s3:ListAllMyBuckets | names and regions; buckets outside the allowed regions are skipped and noted | — (every call in this table is exercised against the Moto emulator: `tests/emulator`) |
| | account | s3control GetPublicAccessBlock | s3:GetAccountPublicAccessBlock | 4 account flags | NoSuchPublicAccessBlockConfiguration → all false (observed) |
| | bucket | GetBucketLocation (only when ListBuckets omits BucketRegion) | s3:GetBucketLocation | bucket region (empty → us-east-1, EU → eu-west-1) | error → bucket not read, coverage PARTIAL (it may be in scope) |
| | bucket | GetPublicAccessBlock | s3:GetBucketPublicAccessBlock | 4 bucket flags | NoSuchPublicAccessBlockConfiguration → all false (observed) |
| | bucket | GetBucketPolicyStatus | s3:GetBucketPolicyStatus | policy_status.is_public | NoSuchBucketPolicy → not public (observed) |
| | bucket | GetBucketPolicy | s3:GetBucketPolicy | policy document (configuration, read by the IAM evaluator; object contents are never read) | NoSuchBucketPolicy → no policy (observed) |
| | bucket | GetBucketVersioning | s3:GetBucketVersioning | Enabled / Suspended / Disabled (never enabled) | — |
| | bucket | GetBucketEncryption | s3:GetEncryptionConfiguration | algorithm; AES256 recorded as AWS default | ServerSideEncryptionConfigurationNotFoundError → SSE-S3, the documented base encryption of every bucket since 2023-01-05, recorded as derived (MEDIUM confidence); configuration without a default rule → UNKNOWN |
| | bucket | GetBucketOwnershipControls | s3:GetBucketOwnershipControls | object ownership | OwnershipControlsNotFoundError → NOT_CONFIGURED |
| | bucket | GetBucketTagging | s3:GetBucketTagging | tags | NoSuchTagSet → no tags |
| IAM (`aws.iam`) | global | ListRoles, GetRole | iam:ListRoles, iam:GetRole | trust policy, path, boundary, tags | — |
| | global | ListAttachedRolePolicies | iam:ListAttachedRolePolicies | attached ARNs, links to customer policies | — |
| | global | ListRolePolicies, GetRolePolicy | iam:ListRolePolicies, iam:GetRolePolicy | inline policy documents | — |
| | global | ListPolicies (Scope=Local), GetPolicyVersion | iam:ListPolicies, iam:GetPolicyVersion | default version id and document | — |
| | global | ListInstanceProfiles | iam:ListInstanceProfiles | profile → roles | — |
| RDS (`aws.rds`) | region | DescribeDBInstances | rds:DescribeDBInstances | public flag, encryption, backup retention, deletion protection, SG links, tags | — |
| CloudTrail (`aws.cloudtrail`) | region | DescribeTrails, GetTrailStatus | cloudtrail:DescribeTrails, cloudtrail:GetTrailStatus | multi-region, log file validation, is_logging (never log content) | — |
| EC2 settings (`aws.ec2`) | region | GetEbsEncryptionByDefault | ec2:GetEbsEncryptionByDefault | ebs_encryption_by_default (one record per region) | — |
| IAM account (`aws.iam`) | global | GetAccountPasswordPolicy | iam:GetAccountPasswordPolicy | exists, minimum length, reuse prevention | NoSuchEntity → no policy (exists false) |
| | global | GetAccountSummary | iam:GetAccountSummary | root MFA, root access keys present | — |
| | global | ListUsers, GetLoginProfile, ListMFADevices, ListAccessKeys | iam:ListUsers, iam:GetLoginProfile, iam:ListMFADevices, iam:ListAccessKeys | console access, MFA device count, per key: status and age in days at observation (the key id is not recorded; no secret is ever returned by these calls) | GetLoginProfile NoSuchEntity → no console access |
| KMS (`aws.kms`) | region | ListKeys, DescribeKey, GetKeyRotationStatus, GetKeyPolicy | kms:ListKeys, kms:DescribeKey, kms:GetKeyRotationStatus, kms:GetKeyPolicy | key manager, spec, state, rotation, whether the key policy is public (never key material) | — |
| Lambda (`aws.lambda`) | region | ListFunctions, GetPolicy, GetFunctionUrlConfig | lambda:ListFunctions, lambda:GetPolicy, lambda:GetFunctionUrlConfig | runtime, public resource policy, function URL auth type (never code or environment values) | ResourceNotFoundException → no policy / no URL |
| DynamoDB (`aws.dynamodb`) | region | ListTables, DescribeContinuousBackups | dynamodb:ListTables, dynamodb:DescribeContinuousBackups | point-in-time recovery (never items) | — |
| SQS (`aws.sqs`) | region | ListQueues, GetQueueAttributes (QueueArn, Policy, SqsManagedSseEnabled, KmsMasterKeyId) | sqs:ListQueues, sqs:GetQueueAttributes | public policy, SSE-SQS, KMS key id (never messages) | missing attribute → UNKNOWN |
| SNS (`aws.sns`) | region | ListTopics, GetTopicAttributes | sns:ListTopics, sns:GetTopicAttributes | public policy, KMS key id (never subscriptions or messages) | — |
| ELBv2 (`aws.elbv2`) | region | DescribeLoadBalancers, DescribeLoadBalancerAttributes, DescribeListeners | elasticloadbalancing:DescribeLoadBalancers, elasticloadbalancing:DescribeLoadBalancerAttributes, elasticloadbalancing:DescribeListeners | type, scheme, access logs, invalid-header dropping, listener protocol/port/redirect | — |
| ECR (`aws.ecr`) | region | DescribeRepositories, GetRepositoryPolicy | ecr:DescribeRepositories, ecr:GetRepositoryPolicy | scan on push, tag mutability, public policy (never images) | RepositoryPolicyNotFoundException → no policy |
| EKS (`aws.eks`) | region | ListClusters, DescribeCluster | eks:ListClusters, eks:DescribeCluster | public endpoint and CIDRs, customer-managed key, enabled log types, tags (never the Kubernetes API) | — |
| GuardDuty (`aws.guardduty`) | region | ListDetectors, GetDetector | guardduty:ListDetectors, guardduty:GetDetector | enabled detector (one record per region; never findings) | — |
| Config (`aws.config`) | region | DescribeConfigurationRecorders, DescribeConfigurationRecorderStatus | config:DescribeConfigurationRecorders, config:DescribeConfigurationRecorderStatus | recording, all supported types (one record per region) | — |
| CloudFront (`aws.cloudfront`) | global | ListDistributions | cloudfront:ListDistributions | viewer protocol policy of every cache behaviour | — |

Behaviour that matters for results:

- Pagination uses the SDK paginators with `StopOnDuplicateToken` and a page cap.
- Concurrency: 4 regions in parallel, 4 concurrent calls per service, 20 s per call, at most 4 SDK attempts with bounded backoff.
- AccessDenied on a listing makes the collector/region DENIED (nothing read) or PARTIAL (something read); on an attribute call the field is ERROR and the collector PARTIAL. It is never "absent" or "false".
- Coverage is recorded per collector and region and drives `COVER-01` (required collectors in the baseline: `aws.s3`, `aws.ec2`, `aws.iam`).
- Account-level settings that exist once per region (EBS encryption by default, GuardDuty, Config) are emitted as one record per allowed region even when nothing is configured, so "not enabled" is a verdict, not an absence (ADR-0011).
- Every call above runs against the Moto 5.2.7 emulator in `tests/emulator` (two tests: the original five services, and the eleven services of ADR-0011 with seeded resources and 27 expected verdicts).

## Minimal IAM policy for the scanner role

Attach to a role in the sandbox account only; assume it through SSO/CLI or OIDC with a short session.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "CspmReadOnlyConfiguration",
      "Effect": "Allow",
      "Action": [
        "ec2:DescribeInstances", "ec2:DescribeVolumes", "ec2:DescribeSecurityGroups", "ec2:DescribeSubnets",
        "ec2:DescribeVpcs", "ec2:DescribeRouteTables", "ec2:DescribeInternetGateways", "ec2:DescribeNetworkAcls",
        "ec2:DescribeNetworkInterfaces",
        "s3:ListAllMyBuckets", "s3:GetBucketLocation", "s3:GetAccountPublicAccessBlock", "s3:GetBucketPublicAccessBlock",
        "s3:GetBucketPolicyStatus", "s3:GetBucketPolicy", "s3:GetBucketVersioning", "s3:GetEncryptionConfiguration",
        "s3:GetBucketOwnershipControls", "s3:GetBucketTagging",
        "iam:ListRoles", "iam:GetRole", "iam:ListAttachedRolePolicies", "iam:ListRolePolicies", "iam:GetRolePolicy",
        "iam:ListPolicies", "iam:GetPolicyVersion", "iam:ListInstanceProfiles",
        "rds:DescribeDBInstances",
        "cloudtrail:DescribeTrails", "cloudtrail:GetTrailStatus",
        "ec2:GetEbsEncryptionByDefault",
        "iam:GetAccountPasswordPolicy", "iam:GetAccountSummary", "iam:ListUsers", "iam:GetLoginProfile",
        "iam:ListMFADevices", "iam:ListAccessKeys",
        "kms:ListKeys", "kms:DescribeKey", "kms:GetKeyRotationStatus", "kms:GetKeyPolicy",
        "lambda:ListFunctions", "lambda:GetPolicy", "lambda:GetFunctionUrlConfig",
        "dynamodb:ListTables", "dynamodb:DescribeContinuousBackups",
        "sqs:ListQueues", "sqs:GetQueueAttributes", "sns:ListTopics", "sns:GetTopicAttributes",
        "elasticloadbalancing:DescribeLoadBalancers", "elasticloadbalancing:DescribeLoadBalancerAttributes",
        "elasticloadbalancing:DescribeListeners",
        "ecr:DescribeRepositories", "ecr:GetRepositoryPolicy", "eks:ListClusters", "eks:DescribeCluster",
        "guardduty:ListDetectors", "guardduty:GetDetector",
        "config:DescribeConfigurationRecorders", "config:DescribeConfigurationRecorderStatus",
        "cloudfront:ListDistributions"
      ],
      "Resource": "*"
    }
  ]
}
```

Deliberately absent: `s3:ListBucket` and `s3:GetObject` (object listing and contents), any `secretsmanager`, `ssm:GetParameter*`, `kms:Decrypt` and every other cryptographic KMS action, `lambda:GetFunction` (code location) and `lambda:GetFunctionConfiguration` (environment), `dynamodb:Scan`/`GetItem`/`Query`, `sqs:ReceiveMessage`, `ecr:BatchGetImage`/`GetDownloadUrlForLayer`, `guardduty:ListFindings`/`GetFindings`, `logs:*`, `cloudtrail:LookupEvents`, `iam:CreateAccessKey`/`UpdateAccessKey`/`DeleteAccessKey`, `iam:GetCredentialReport` (`ListAccessKeys` returns metadata only, and the key id is dropped), and every write action. Do not use AdministratorAccess or ReadOnlyAccess (the latter can read object contents and secrets metadata).

## Status

LIVE collection is implemented, unit-tested against typed SDK fixtures (`internal/collect/aws/collector_test.go`, `more_test.go`) and run against the Moto emulator, but it has **not been validated against a real account** in this repository: status `LIVE_NOT_VALIDATED` until `tests/integration/aws_live_test.go` (build tag `live`) is run on an owned sandbox and its output is recorded in PROGRESS.md.
