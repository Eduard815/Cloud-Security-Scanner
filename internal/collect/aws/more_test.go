package aws

// Unit tests on fakes (no AWS call): the coverage-extension collectors map SDK
// responses to canonical fields. The same calls run against the Moto emulator
// in tests/emulator.

import (
	"context"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudfront"
	cftypes "github.com/aws/aws-sdk-go-v2/service/cloudfront/types"
	"github.com/aws/aws-sdk-go-v2/service/configservice"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	ddbtypes "github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/ecr"
	ecrtypes "github.com/aws/aws-sdk-go-v2/service/ecr/types"
	"github.com/aws/aws-sdk-go-v2/service/eks"
	ekstypes "github.com/aws/aws-sdk-go-v2/service/eks/types"
	elbv2 "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"
	elbtypes "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2/types"
	"github.com/aws/aws-sdk-go-v2/service/guardduty"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	kmstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/aws/aws-sdk-go-v2/service/lambda"
	lambdatypes "github.com/aws/aws-sdk-go-v2/service/lambda/types"
	"github.com/aws/aws-sdk-go-v2/service/sns"
	snstypes "github.com/aws/aws-sdk-go-v2/service/sns/types"
	"github.com/aws/aws-sdk-go-v2/service/sqs"

	"cloud-security-scanner/internal/domain"
)

const publicDoc = `{"Statement":[{"Effect":"Allow","Principal":"*","Action":"*","Resource":"*"}]}`

func (f *fakes) KMS(string) KMSAPI             { return fakeMore{} }
func (f *fakes) Lambda(string) LambdaAPI       { return fakeMore{} }
func (f *fakes) DynamoDB(string) DynamoDBAPI   { return fakeMore{} }
func (f *fakes) SQS(string) SQSAPI             { return fakeMore{} }
func (f *fakes) SNS(string) SNSAPI             { return fakeMore{} }
func (f *fakes) ELBv2(string) ELBv2API         { return fakeMore{} }
func (f *fakes) ECR(string) ECRAPI             { return fakeMore{} }
func (f *fakes) EKS(string) EKSAPI             { return fakeMore{} }
func (f *fakes) GuardDuty(string) GuardDutyAPI { return fakeMore{} }
func (f *fakes) Config(string) ConfigAPI       { return fakeMore{} }
func (f *fakes) CloudFront() CloudFrontAPI     { return fakeMore{} }

func (f *fakeEC2) GetEbsEncryptionByDefault(context.Context, *ec2.GetEbsEncryptionByDefaultInput, ...func(*ec2.Options)) (*ec2.GetEbsEncryptionByDefaultOutput, error) {
	return &ec2.GetEbsEncryptionByDefaultOutput{EbsEncryptionByDefault: aws.Bool(false)}, nil
}

func (f *fakeIAM) GetAccountPasswordPolicy(context.Context, *iam.GetAccountPasswordPolicyInput, ...func(*iam.Options)) (*iam.GetAccountPasswordPolicyOutput, error) {
	return nil, apiErr("NoSuchEntity")
}
func (f *fakeIAM) GetAccountSummary(context.Context, *iam.GetAccountSummaryInput, ...func(*iam.Options)) (*iam.GetAccountSummaryOutput, error) {
	return &iam.GetAccountSummaryOutput{SummaryMap: map[string]int32{"AccountMFAEnabled": 1, "AccountAccessKeysPresent": 0}}, nil
}
func (f *fakeIAM) ListUsers(context.Context, *iam.ListUsersInput, ...func(*iam.Options)) (*iam.ListUsersOutput, error) {
	return &iam.ListUsersOutput{Users: []iamtypes.User{{UserName: aws.String("ana"), Arn: aws.String("arn:aws:iam::" + acct + ":user/ana")}}}, nil
}
func (f *fakeIAM) GetLoginProfile(context.Context, *iam.GetLoginProfileInput, ...func(*iam.Options)) (*iam.GetLoginProfileOutput, error) {
	return &iam.GetLoginProfileOutput{}, nil
}
func (f *fakeIAM) ListMFADevices(context.Context, *iam.ListMFADevicesInput, ...func(*iam.Options)) (*iam.ListMFADevicesOutput, error) {
	return &iam.ListMFADevicesOutput{}, nil
}
func (f *fakeIAM) ListAccessKeys(context.Context, *iam.ListAccessKeysInput, ...func(*iam.Options)) (*iam.ListAccessKeysOutput, error) {
	created := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	return &iam.ListAccessKeysOutput{AccessKeyMetadata: []iamtypes.AccessKeyMetadata{{AccessKeyId: aws.String("AKIAEXAMPLEONLY0000"), Status: "Active", CreateDate: &created}}}, nil
}

type fakeMore struct{}

func (fakeMore) ListKeys(context.Context, *kms.ListKeysInput, ...func(*kms.Options)) (*kms.ListKeysOutput, error) {
	return &kms.ListKeysOutput{Keys: []kmstypes.KeyListEntry{{KeyId: aws.String("k1"), KeyArn: aws.String("arn:aws:kms:eu-central-1:" + acct + ":key/k1")}}}, nil
}
func (fakeMore) DescribeKey(context.Context, *kms.DescribeKeyInput, ...func(*kms.Options)) (*kms.DescribeKeyOutput, error) {
	return &kms.DescribeKeyOutput{KeyMetadata: &kmstypes.KeyMetadata{KeyManager: "CUSTOMER", KeySpec: "SYMMETRIC_DEFAULT", KeyState: "Enabled"}}, nil
}
func (fakeMore) GetKeyRotationStatus(context.Context, *kms.GetKeyRotationStatusInput, ...func(*kms.Options)) (*kms.GetKeyRotationStatusOutput, error) {
	return &kms.GetKeyRotationStatusOutput{KeyRotationEnabled: false}, nil
}
func (fakeMore) GetKeyPolicy(context.Context, *kms.GetKeyPolicyInput, ...func(*kms.Options)) (*kms.GetKeyPolicyOutput, error) {
	return &kms.GetKeyPolicyOutput{Policy: aws.String(`{"Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::` + acct + `:root"},"Action":"kms:*","Resource":"*"}]}`)}, nil
}
func (fakeMore) ListFunctions(context.Context, *lambda.ListFunctionsInput, ...func(*lambda.Options)) (*lambda.ListFunctionsOutput, error) {
	return &lambda.ListFunctionsOutput{Functions: []lambdatypes.FunctionConfiguration{{FunctionName: aws.String("fn"), Runtime: "python3.12"}}}, nil
}
func (fakeMore) GetPolicy(context.Context, *lambda.GetPolicyInput, ...func(*lambda.Options)) (*lambda.GetPolicyOutput, error) {
	return &lambda.GetPolicyOutput{Policy: aws.String(publicDoc)}, nil
}
func (fakeMore) GetFunctionUrlConfig(context.Context, *lambda.GetFunctionUrlConfigInput, ...func(*lambda.Options)) (*lambda.GetFunctionUrlConfigOutput, error) {
	return nil, apiErr("ResourceNotFoundException")
}
func (fakeMore) ListTables(context.Context, *dynamodb.ListTablesInput, ...func(*dynamodb.Options)) (*dynamodb.ListTablesOutput, error) {
	return &dynamodb.ListTablesOutput{TableNames: []string{"orders"}}, nil
}
func (fakeMore) DescribeContinuousBackups(context.Context, *dynamodb.DescribeContinuousBackupsInput, ...func(*dynamodb.Options)) (*dynamodb.DescribeContinuousBackupsOutput, error) {
	return &dynamodb.DescribeContinuousBackupsOutput{ContinuousBackupsDescription: &ddbtypes.ContinuousBackupsDescription{
		PointInTimeRecoveryDescription: &ddbtypes.PointInTimeRecoveryDescription{PointInTimeRecoveryStatus: "DISABLED"}}}, nil
}
func (fakeMore) ListQueues(context.Context, *sqs.ListQueuesInput, ...func(*sqs.Options)) (*sqs.ListQueuesOutput, error) {
	return &sqs.ListQueuesOutput{QueueUrls: []string{"https://sqs.eu-central-1.amazonaws.com/" + acct + "/jobs"}}, nil
}
func (fakeMore) GetQueueAttributes(context.Context, *sqs.GetQueueAttributesInput, ...func(*sqs.Options)) (*sqs.GetQueueAttributesOutput, error) {
	return &sqs.GetQueueAttributesOutput{Attributes: map[string]string{"QueueArn": "arn:aws:sqs:eu-central-1:" + acct + ":jobs", "SqsManagedSseEnabled": "false"}}, nil
}
func (fakeMore) ListTopics(context.Context, *sns.ListTopicsInput, ...func(*sns.Options)) (*sns.ListTopicsOutput, error) {
	return &sns.ListTopicsOutput{Topics: []snstypes.Topic{{TopicArn: aws.String("arn:aws:sns:eu-central-1:" + acct + ":alerts")}}}, nil
}
func (fakeMore) GetTopicAttributes(context.Context, *sns.GetTopicAttributesInput, ...func(*sns.Options)) (*sns.GetTopicAttributesOutput, error) {
	return &sns.GetTopicAttributesOutput{Attributes: map[string]string{"Policy": publicDoc}}, nil
}
func (fakeMore) DescribeLoadBalancers(context.Context, *elbv2.DescribeLoadBalancersInput, ...func(*elbv2.Options)) (*elbv2.DescribeLoadBalancersOutput, error) {
	return &elbv2.DescribeLoadBalancersOutput{LoadBalancers: []elbtypes.LoadBalancer{{LoadBalancerName: aws.String("web"), LoadBalancerArn: aws.String("arn:lb"), Type: "application", Scheme: "internet-facing"}}}, nil
}
func (fakeMore) DescribeLoadBalancerAttributes(context.Context, *elbv2.DescribeLoadBalancerAttributesInput, ...func(*elbv2.Options)) (*elbv2.DescribeLoadBalancerAttributesOutput, error) {
	return &elbv2.DescribeLoadBalancerAttributesOutput{Attributes: []elbtypes.LoadBalancerAttribute{{Key: aws.String("access_logs.s3.enabled"), Value: aws.String("true")}}}, nil
}
func (fakeMore) DescribeListeners(context.Context, *elbv2.DescribeListenersInput, ...func(*elbv2.Options)) (*elbv2.DescribeListenersOutput, error) {
	return &elbv2.DescribeListenersOutput{Listeners: []elbtypes.Listener{
		{Protocol: "HTTP", Port: aws.Int32(80), DefaultActions: []elbtypes.Action{{Type: "redirect", RedirectConfig: &elbtypes.RedirectActionConfig{Protocol: aws.String("HTTPS")}}}},
		{Protocol: "HTTP", Port: aws.Int32(8080), DefaultActions: []elbtypes.Action{{Type: "forward"}}}}}, nil
}
func (fakeMore) DescribeRepositories(context.Context, *ecr.DescribeRepositoriesInput, ...func(*ecr.Options)) (*ecr.DescribeRepositoriesOutput, error) {
	return &ecr.DescribeRepositoriesOutput{Repositories: []ecrtypes.Repository{{RepositoryName: aws.String("app"), ImageTagMutability: "MUTABLE",
		ImageScanningConfiguration: &ecrtypes.ImageScanningConfiguration{ScanOnPush: true}}}}, nil
}
func (fakeMore) GetRepositoryPolicy(context.Context, *ecr.GetRepositoryPolicyInput, ...func(*ecr.Options)) (*ecr.GetRepositoryPolicyOutput, error) {
	return nil, apiErr("RepositoryPolicyNotFoundException")
}
func (fakeMore) ListClusters(context.Context, *eks.ListClustersInput, ...func(*eks.Options)) (*eks.ListClustersOutput, error) {
	return &eks.ListClustersOutput{Clusters: []string{"prod"}}, nil
}
func (fakeMore) DescribeCluster(context.Context, *eks.DescribeClusterInput, ...func(*eks.Options)) (*eks.DescribeClusterOutput, error) {
	return &eks.DescribeClusterOutput{Cluster: &ekstypes.Cluster{Arn: aws.String("arn:eks"),
		ResourcesVpcConfig: &ekstypes.VpcConfigResponse{EndpointPublicAccess: true, PublicAccessCidrs: []string{"0.0.0.0/0"}},
		EncryptionConfig:   []ekstypes.EncryptionConfig{{Provider: nil}},
		Logging:            &ekstypes.Logging{ClusterLogging: []ekstypes.LogSetup{{Enabled: aws.Bool(true), Types: []ekstypes.LogType{"api"}}, {Enabled: aws.Bool(false), Types: []ekstypes.LogType{"audit"}}}}}}, nil
}
func (fakeMore) ListDetectors(context.Context, *guardduty.ListDetectorsInput, ...func(*guardduty.Options)) (*guardduty.ListDetectorsOutput, error) {
	return &guardduty.ListDetectorsOutput{}, nil
}
func (fakeMore) GetDetector(context.Context, *guardduty.GetDetectorInput, ...func(*guardduty.Options)) (*guardduty.GetDetectorOutput, error) {
	return &guardduty.GetDetectorOutput{Status: "ENABLED"}, nil
}
func (fakeMore) DescribeConfigurationRecorders(context.Context, *configservice.DescribeConfigurationRecordersInput, ...func(*configservice.Options)) (*configservice.DescribeConfigurationRecordersOutput, error) {
	return &configservice.DescribeConfigurationRecordersOutput{}, nil
}
func (fakeMore) DescribeConfigurationRecorderStatus(context.Context, *configservice.DescribeConfigurationRecorderStatusInput, ...func(*configservice.Options)) (*configservice.DescribeConfigurationRecorderStatusOutput, error) {
	return &configservice.DescribeConfigurationRecorderStatusOutput{}, nil
}
func (fakeMore) ListDistributions(context.Context, *cloudfront.ListDistributionsInput, ...func(*cloudfront.Options)) (*cloudfront.ListDistributionsOutput, error) {
	return &cloudfront.ListDistributionsOutput{DistributionList: &cftypes.DistributionList{Items: []cftypes.DistributionSummary{{Id: aws.String("E1"),
		DefaultCacheBehavior: &cftypes.DefaultCacheBehavior{ViewerProtocolPolicy: "redirect-to-https"},
		CacheBehaviors:       &cftypes.CacheBehaviors{Items: []cftypes.CacheBehavior{{ViewerProtocolPolicy: "allow-all"}}}}}}}, nil
}

func TestCoverageExtensionCollectors(t *testing.T) {
	f := newFakes()
	c := New(f)
	c.Now = func() time.Time { return time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC) }
	sink := &SliceSink{}
	cov, err := c.Collect(context.Background(), Scope{AccountID: acct, Regions: []string{"eu-central-1"}}, sink)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range cov {
		if e.Status != domain.CoverageComplete {
			t.Errorf("%s/%s: %s %s", e.Collector, e.Region, e.Status, e.ErrorCode)
		}
	}
	byType := map[string]domain.RawRecord{}
	for _, r := range sink.Records {
		byType[r.Type] = r
	}
	want := map[string]map[string]any{
		"aws.kms.key":                 {"key_manager": "CUSTOMER", "rotation_enabled": false, "policy_public": false},
		"aws.lambda.function":         {"policy_public": true, "url_auth_type": "NO_URL"},
		"aws.dynamodb.table":          {"point_in_time_recovery": false},
		"aws.sqs.queue":               {"queue_name": "jobs", "sse_sqs_enabled": false, "kms_master_key_id": "", "policy_public": false},
		"aws.sns.topic":               {"name": "alerts", "policy_public": true, "kms_master_key_id": ""},
		"aws.elbv2.load_balancer":     {"access_logs_enabled": true, "drop_invalid_header_fields": false},
		"aws.ecr.repository":          {"scan_on_push": true, "image_tag_mutability": "MUTABLE", "policy_public": false},
		"aws.eks.cluster":             {"endpoint_public_access": true, "secrets_encryption": false},
		"aws.guardduty.region_status": {"enabled": false, "detector_count": 0},
		"aws.config.region_status":    {"recording": false, "all_supported": false},
		"aws.ec2.account_settings":    {"ebs_encryption_by_default": false},
		"aws.iam.password_policy":     {"exists": false, "minimum_password_length": 0},
		"aws.iam.account_summary":     {"root_mfa_enabled": true, "root_access_keys_present": false},
		"aws.iam.user":                {"console_access": true, "mfa_device_count": 0},
	}
	for typ, fields := range want {
		r, ok := byType[typ]
		if !ok {
			t.Errorf("%s: no record", typ)
			continue
		}
		for k, v := range fields {
			if r.Data[k] != v {
				t.Errorf("%s.%s = %#v, want %#v", typ, k, r.Data[k], v)
			}
		}
	}
	ls := byType["aws.elbv2.load_balancer"].Data["listeners"].([]any)
	if len(ls) != 2 || ls[0].(map[string]any)["redirects_to_https"] != true || ls[1].(map[string]any)["redirects_to_https"] != false {
		t.Errorf("listeners: %v", ls)
	}
	logs := byType["aws.eks.cluster"].Data["enabled_log_types"].([]any)
	if len(logs) != 1 || logs[0] != "api" {
		t.Errorf("only enabled log types count: %v", logs)
	}
	keys := byType["aws.iam.user"].Data["access_keys"].([]any)
	k := keys[0].(map[string]any)
	if k["age_days"] != 120 || k["status"] != "Active" || len(k) != 2 {
		t.Errorf("access key metadata (no id): %v", k)
	}
	cf := byType["aws.cloudfront.distribution"].Data["viewer_protocol_policies"].([]any)
	if len(cf) != 2 || cf[1] != "allow-all" {
		t.Errorf("viewer policies: %v", cf)
	}
}
