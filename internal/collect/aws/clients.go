package aws

import (
	"context"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/retry"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/cloudfront"
	"github.com/aws/aws-sdk-go-v2/service/cloudtrail"
	"github.com/aws/aws-sdk-go-v2/service/configservice"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/ecr"
	"github.com/aws/aws-sdk-go-v2/service/eks"
	elbv2 "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"
	"github.com/aws/aws-sdk-go-v2/service/guardduty"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/lambda"
	"github.com/aws/aws-sdk-go-v2/service/rds"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3control"
	"github.com/aws/aws-sdk-go-v2/service/sns"
	"github.com/aws/aws-sdk-go-v2/service/sqs"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

// The interfaces below are the exact read-only subset of each SDK client the
// collector calls. docs/aws-coverage.md lists the same operations and the
// minimal IAM policy. Nothing here can write.

// STSAPI verifies the caller identity.
type STSAPI interface {
	GetCallerIdentity(context.Context, *sts.GetCallerIdentityInput, ...func(*sts.Options)) (*sts.GetCallerIdentityOutput, error)
}

// EC2API is the EC2/VPC/EBS describe subset.
type EC2API interface {
	ec2.DescribeInstancesAPIClient
	ec2.DescribeSecurityGroupsAPIClient
	ec2.DescribeVolumesAPIClient
	ec2.DescribeSubnetsAPIClient
	ec2.DescribeVpcsAPIClient
	ec2.DescribeRouteTablesAPIClient
	ec2.DescribeInternetGatewaysAPIClient
	ec2.DescribeNetworkAclsAPIClient
	ec2.DescribeNetworkInterfacesAPIClient
	GetEbsEncryptionByDefault(context.Context, *ec2.GetEbsEncryptionByDefaultInput, ...func(*ec2.Options)) (*ec2.GetEbsEncryptionByDefaultOutput, error)
}

// S3API is the bucket configuration subset. ListObjects / GetObject are deliberately absent.
type S3API interface {
	s3.ListBucketsAPIClient
	GetBucketLocation(context.Context, *s3.GetBucketLocationInput, ...func(*s3.Options)) (*s3.GetBucketLocationOutput, error)
	GetPublicAccessBlock(context.Context, *s3.GetPublicAccessBlockInput, ...func(*s3.Options)) (*s3.GetPublicAccessBlockOutput, error)
	GetBucketPolicyStatus(context.Context, *s3.GetBucketPolicyStatusInput, ...func(*s3.Options)) (*s3.GetBucketPolicyStatusOutput, error)
	GetBucketPolicy(context.Context, *s3.GetBucketPolicyInput, ...func(*s3.Options)) (*s3.GetBucketPolicyOutput, error)
	GetBucketVersioning(context.Context, *s3.GetBucketVersioningInput, ...func(*s3.Options)) (*s3.GetBucketVersioningOutput, error)
	GetBucketEncryption(context.Context, *s3.GetBucketEncryptionInput, ...func(*s3.Options)) (*s3.GetBucketEncryptionOutput, error)
	GetBucketOwnershipControls(context.Context, *s3.GetBucketOwnershipControlsInput, ...func(*s3.Options)) (*s3.GetBucketOwnershipControlsOutput, error)
	GetBucketTagging(context.Context, *s3.GetBucketTaggingInput, ...func(*s3.Options)) (*s3.GetBucketTaggingOutput, error)
}

// S3ControlAPI reads the account-level Block Public Access.
type S3ControlAPI interface {
	GetPublicAccessBlock(context.Context, *s3control.GetPublicAccessBlockInput, ...func(*s3control.Options)) (*s3control.GetPublicAccessBlockOutput, error)
}

// IAMAPI is the role/policy read subset. No credential or write operation.
type IAMAPI interface {
	iam.ListRolesAPIClient
	iam.ListAttachedRolePoliciesAPIClient
	iam.ListRolePoliciesAPIClient
	iam.ListPoliciesAPIClient
	iam.ListInstanceProfilesAPIClient
	GetRole(context.Context, *iam.GetRoleInput, ...func(*iam.Options)) (*iam.GetRoleOutput, error)
	GetRolePolicy(context.Context, *iam.GetRolePolicyInput, ...func(*iam.Options)) (*iam.GetRolePolicyOutput, error)
	GetPolicyVersion(context.Context, *iam.GetPolicyVersionInput, ...func(*iam.Options)) (*iam.GetPolicyVersionOutput, error)
	// Account settings and users: metadata only (no secret, no credential report).
	iam.ListUsersAPIClient
	iam.ListAccessKeysAPIClient
	iam.ListMFADevicesAPIClient
	GetAccountPasswordPolicy(context.Context, *iam.GetAccountPasswordPolicyInput, ...func(*iam.Options)) (*iam.GetAccountPasswordPolicyOutput, error)
	GetAccountSummary(context.Context, *iam.GetAccountSummaryInput, ...func(*iam.Options)) (*iam.GetAccountSummaryOutput, error)
	GetLoginProfile(context.Context, *iam.GetLoginProfileInput, ...func(*iam.Options)) (*iam.GetLoginProfileOutput, error)
}

// RDSAPI reads instance configuration.
type RDSAPI interface {
	rds.DescribeDBInstancesAPIClient
}

// CloudTrailAPI reads trail configuration and logging status (never log content).
type CloudTrailAPI interface {
	DescribeTrails(context.Context, *cloudtrail.DescribeTrailsInput, ...func(*cloudtrail.Options)) (*cloudtrail.DescribeTrailsOutput, error)
	GetTrailStatus(context.Context, *cloudtrail.GetTrailStatusInput, ...func(*cloudtrail.Options)) (*cloudtrail.GetTrailStatusOutput, error)
}

// KMSAPI reads key metadata, rotation status and key policies (never key material).
type KMSAPI interface {
	kms.ListKeysAPIClient
	DescribeKey(context.Context, *kms.DescribeKeyInput, ...func(*kms.Options)) (*kms.DescribeKeyOutput, error)
	GetKeyRotationStatus(context.Context, *kms.GetKeyRotationStatusInput, ...func(*kms.Options)) (*kms.GetKeyRotationStatusOutput, error)
	GetKeyPolicy(context.Context, *kms.GetKeyPolicyInput, ...func(*kms.Options)) (*kms.GetKeyPolicyOutput, error)
}

// LambdaAPI reads function configuration, resource policies and URL settings
// (never code or environment variables).
type LambdaAPI interface {
	lambda.ListFunctionsAPIClient
	GetPolicy(context.Context, *lambda.GetPolicyInput, ...func(*lambda.Options)) (*lambda.GetPolicyOutput, error)
	GetFunctionUrlConfig(context.Context, *lambda.GetFunctionUrlConfigInput, ...func(*lambda.Options)) (*lambda.GetFunctionUrlConfigOutput, error)
}

// DynamoDBAPI reads table names and backup settings (never items).
type DynamoDBAPI interface {
	dynamodb.ListTablesAPIClient
	DescribeContinuousBackups(context.Context, *dynamodb.DescribeContinuousBackupsInput, ...func(*dynamodb.Options)) (*dynamodb.DescribeContinuousBackupsOutput, error)
}

// SQSAPI reads queue attributes (never messages).
type SQSAPI interface {
	sqs.ListQueuesAPIClient
	GetQueueAttributes(context.Context, *sqs.GetQueueAttributesInput, ...func(*sqs.Options)) (*sqs.GetQueueAttributesOutput, error)
}

// SNSAPI reads topic attributes (never subscriptions' endpoints or messages).
type SNSAPI interface {
	sns.ListTopicsAPIClient
	GetTopicAttributes(context.Context, *sns.GetTopicAttributesInput, ...func(*sns.Options)) (*sns.GetTopicAttributesOutput, error)
}

// ELBv2API reads load balancers, their attributes and listeners.
type ELBv2API interface {
	elbv2.DescribeLoadBalancersAPIClient
	elbv2.DescribeListenersAPIClient
	DescribeLoadBalancerAttributes(context.Context, *elbv2.DescribeLoadBalancerAttributesInput, ...func(*elbv2.Options)) (*elbv2.DescribeLoadBalancerAttributesOutput, error)
}

// ECRAPI reads repository settings and policies (never images).
type ECRAPI interface {
	ecr.DescribeRepositoriesAPIClient
	GetRepositoryPolicy(context.Context, *ecr.GetRepositoryPolicyInput, ...func(*ecr.Options)) (*ecr.GetRepositoryPolicyOutput, error)
}

// EKSAPI reads cluster configuration (never the Kubernetes API).
type EKSAPI interface {
	eks.ListClustersAPIClient
	DescribeCluster(context.Context, *eks.DescribeClusterInput, ...func(*eks.Options)) (*eks.DescribeClusterOutput, error)
}

// GuardDutyAPI reads detector status (never findings).
type GuardDutyAPI interface {
	guardduty.ListDetectorsAPIClient
	GetDetector(context.Context, *guardduty.GetDetectorInput, ...func(*guardduty.Options)) (*guardduty.GetDetectorOutput, error)
}

// ConfigAPI reads configuration recorder settings and status.
type ConfigAPI interface {
	DescribeConfigurationRecorders(context.Context, *configservice.DescribeConfigurationRecordersInput, ...func(*configservice.Options)) (*configservice.DescribeConfigurationRecordersOutput, error)
	DescribeConfigurationRecorderStatus(context.Context, *configservice.DescribeConfigurationRecorderStatusInput, ...func(*configservice.Options)) (*configservice.DescribeConfigurationRecorderStatusOutput, error)
}

// CloudFrontAPI lists distributions (global service).
type CloudFrontAPI interface {
	cloudfront.ListDistributionsAPIClient
}

// Factory builds clients. Regional clients are created per allowed region only.
type Factory interface {
	STS() STSAPI
	IAM() IAMAPI
	S3Control() S3ControlAPI
	S3(region string) S3API
	EC2(region string) EC2API
	RDS(region string) RDSAPI
	CloudTrail(region string) CloudTrailAPI
	KMS(region string) KMSAPI
	Lambda(region string) LambdaAPI
	DynamoDB(region string) DynamoDBAPI
	SQS(region string) SQSAPI
	SNS(region string) SNSAPI
	ELBv2(region string) ELBv2API
	ECR(region string) ECRAPI
	EKS(region string) EKSAPI
	GuardDuty(region string) GuardDutyAPI
	Config(region string) ConfigAPI
	CloudFront() CloudFrontAPI
}

// SDKFactory uses the official SDK endpoints only: no endpoint override is
// accepted (SSRF control), retries are bounded, credentials come from the
// default chain (SSO/CLI profile or a temporary role), never from the API.
type SDKFactory struct{ cfg aws.Config }

// LoadSDK loads the default configuration with an optional named profile.
func LoadSDK(ctx context.Context, profile, homeRegion string) (*SDKFactory, error) {
	opts := []func(*config.LoadOptions) error{
		config.WithRegion(homeRegion),
		config.WithRetryer(func() aws.Retryer {
			return retry.AddWithMaxBackoffDelay(retry.AddWithMaxAttempts(retry.NewStandard(), 4), 5*time.Second)
		}),
	}
	if profile != "" {
		opts = append(opts, config.WithSharedConfigProfile(profile))
	}
	cfg, err := config.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return nil, err
	}
	cfg.BaseEndpoint = nil
	return &SDKFactory{cfg: cfg}, nil
}

// NewSDKFactory wraps an already loaded configuration. Any endpoint override is
// dropped, as in LoadSDK: requests always target the official AWS endpoints.
// (The emulator test keeps those endpoints and redirects at the HTTP transport.)
func NewSDKFactory(cfg aws.Config) *SDKFactory {
	cfg.BaseEndpoint = nil
	return &SDKFactory{cfg: cfg}
}

func (f *SDKFactory) regional(region string) aws.Config {
	c := f.cfg.Copy()
	c.Region = region
	return c
}

func (f *SDKFactory) STS() STSAPI             { return sts.NewFromConfig(f.cfg) }
func (f *SDKFactory) IAM() IAMAPI             { return iam.NewFromConfig(f.cfg) }
func (f *SDKFactory) S3Control() S3ControlAPI { return s3control.NewFromConfig(f.cfg) }
func (f *SDKFactory) S3(region string) S3API  { return s3.NewFromConfig(f.regional(region)) }
func (f *SDKFactory) EC2(region string) EC2API {
	return ec2.NewFromConfig(f.regional(region))
}
func (f *SDKFactory) RDS(region string) RDSAPI { return rds.NewFromConfig(f.regional(region)) }
func (f *SDKFactory) CloudTrail(region string) CloudTrailAPI {
	return cloudtrail.NewFromConfig(f.regional(region))
}

func (f *SDKFactory) KMS(region string) KMSAPI       { return kms.NewFromConfig(f.regional(region)) }
func (f *SDKFactory) Lambda(region string) LambdaAPI { return lambda.NewFromConfig(f.regional(region)) }
func (f *SDKFactory) DynamoDB(region string) DynamoDBAPI {
	return dynamodb.NewFromConfig(f.regional(region))
}
func (f *SDKFactory) SQS(region string) SQSAPI     { return sqs.NewFromConfig(f.regional(region)) }
func (f *SDKFactory) SNS(region string) SNSAPI     { return sns.NewFromConfig(f.regional(region)) }
func (f *SDKFactory) ELBv2(region string) ELBv2API { return elbv2.NewFromConfig(f.regional(region)) }
func (f *SDKFactory) ECR(region string) ECRAPI     { return ecr.NewFromConfig(f.regional(region)) }
func (f *SDKFactory) EKS(region string) EKSAPI     { return eks.NewFromConfig(f.regional(region)) }
func (f *SDKFactory) GuardDuty(region string) GuardDutyAPI {
	return guardduty.NewFromConfig(f.regional(region))
}
func (f *SDKFactory) Config(region string) ConfigAPI {
	return configservice.NewFromConfig(f.regional(region))
}

// CloudFront is a global service served from us-east-1.
func (f *SDKFactory) CloudFront() CloudFrontAPI {
	return cloudfront.NewFromConfig(f.regional("us-east-1"))
}
