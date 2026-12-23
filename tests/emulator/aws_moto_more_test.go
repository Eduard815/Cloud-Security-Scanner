//go:build emulator

package emulator

// The coverage-extension collectors (ADR-0011) against the Moto emulator: the
// test creates one hardened and one weak resource per service through the real
// SDK, runs the production collector, and checks the rule verdicts. Moto is an
// emulator, not AWS: this checks the calls and their parsing, not AWS's own
// behaviour (LIMITATIONS.md).

import (
	"archive/zip"
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudfront"
	cftypes "github.com/aws/aws-sdk-go-v2/service/cloudfront/types"
	"github.com/aws/aws-sdk-go-v2/service/configservice"
	cfgtypes "github.com/aws/aws-sdk-go-v2/service/configservice/types"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	ddbtypes "github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/ecr"
	ecrtypes "github.com/aws/aws-sdk-go-v2/service/ecr/types"
	"github.com/aws/aws-sdk-go-v2/service/eks"
	ekstypes "github.com/aws/aws-sdk-go-v2/service/eks/types"
	elbv2 "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"
	elbtypes "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2/types"
	"github.com/aws/aws-sdk-go-v2/service/guardduty"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/lambda"
	lambdatypes "github.com/aws/aws-sdk-go-v2/service/lambda/types"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/aws-sdk-go-v2/service/sns"
	"github.com/aws/aws-sdk-go-v2/service/sqs"
	sqstypes "github.com/aws/aws-sdk-go-v2/service/sqs/types"

	awscol "cloud-security-scanner/internal/collect/aws"
	"cloud-security-scanner/internal/config"
	"cloud-security-scanner/internal/domain"
	"cloud-security-scanner/internal/policy"
	"cloud-security-scanner/internal/scan"
)

const anyone = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"%s","Resource":"*"}]}`

func pub(action string) *string { return aws.String(strings.Replace(anyone, "%s", action, 1)) }

func handlerZip(t *testing.T) []byte {
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	f, err := w.Create("index.py")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.Write([]byte("def handler(event, context):\n    return 'ok'\n"))
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func seedMore(t *testing.T, cfg aws.Config) {
	t.Helper()
	ctx := context.Background()
	must := func(what string, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("seed %s: %v", what, err)
		}
	}
	ic := iam.NewFromConfig(cfg)
	role, err := ic.CreateRole(ctx, &iam.CreateRoleInput{RoleName: aws.String("svc-role"),
		AssumeRolePolicyDocument: aws.String(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole"}]}`)})
	must("role", err)
	roleARN := role.Role.Arn

	// KMS: one key with rotation, one without and with a policy open to anyone.
	kc := kms.NewFromConfig(cfg)
	good, err := kc.CreateKey(ctx, &kms.CreateKeyInput{Description: aws.String("rotated")})
	must("key", err)
	_, err = kc.EnableKeyRotation(ctx, &kms.EnableKeyRotationInput{KeyId: good.KeyMetadata.KeyId})
	must("rotation", err)
	_, err = kc.CreateKey(ctx, &kms.CreateKeyInput{Description: aws.String("open"), Policy: pub("kms:*")})
	must("open key", err)

	// Lambda: a function anyone may invoke, through a URL without authentication.
	lc := lambda.NewFromConfig(cfg)
	_, err = lc.CreateFunction(ctx, &lambda.CreateFunctionInput{FunctionName: aws.String("open-fn"), Role: roleARN, Runtime: lambdatypes.RuntimePython312,
		Handler: aws.String("index.handler"), Code: &lambdatypes.FunctionCode{ZipFile: handlerZip(t)}})
	must("function", err)
	_, err = lc.AddPermission(ctx, &lambda.AddPermissionInput{FunctionName: aws.String("open-fn"), StatementId: aws.String("anyone"),
		Action: aws.String("lambda:InvokeFunction"), Principal: aws.String("*")})
	must("permission", err)
	_, err = lc.CreateFunctionUrlConfig(ctx, &lambda.CreateFunctionUrlConfigInput{FunctionName: aws.String("open-fn"), AuthType: lambdatypes.FunctionUrlAuthTypeNone})
	must("function url", err)

	// DynamoDB: one table with point-in-time recovery, one without.
	dc := dynamodb.NewFromConfig(cfg)
	for _, n := range []string{"orders", "sessions"} {
		_, err = dc.CreateTable(ctx, &dynamodb.CreateTableInput{TableName: aws.String(n), BillingMode: ddbtypes.BillingModePayPerRequest,
			AttributeDefinitions: []ddbtypes.AttributeDefinition{{AttributeName: aws.String("id"), AttributeType: ddbtypes.ScalarAttributeTypeS}},
			KeySchema:            []ddbtypes.KeySchemaElement{{AttributeName: aws.String("id"), KeyType: ddbtypes.KeyTypeHash}}})
		must("table "+n, err)
	}
	_, err = dc.UpdateContinuousBackups(ctx, &dynamodb.UpdateContinuousBackupsInput{TableName: aws.String("orders"),
		PointInTimeRecoverySpecification: &ddbtypes.PointInTimeRecoverySpecification{PointInTimeRecoveryEnabled: aws.Bool(true)}})
	must("pitr", err)

	// SQS: an unencrypted queue anyone may send to, and an encrypted private one.
	qc := sqs.NewFromConfig(cfg)
	_, err = qc.CreateQueue(ctx, &sqs.CreateQueueInput{QueueName: aws.String("open-q"), Attributes: map[string]string{
		string(sqstypes.QueueAttributeNameSqsManagedSseEnabled): "false", string(sqstypes.QueueAttributeNamePolicy): *pub("sqs:SendMessage")}})
	must("open queue", err)
	_, err = qc.CreateQueue(ctx, &sqs.CreateQueueInput{QueueName: aws.String("private-q"), Attributes: map[string]string{
		string(sqstypes.QueueAttributeNameSqsManagedSseEnabled): "true"}})
	must("private queue", err)

	// SNS: an unencrypted topic anyone may publish to.
	nc := sns.NewFromConfig(cfg)
	topic, err := nc.CreateTopic(ctx, &sns.CreateTopicInput{Name: aws.String("open-topic")})
	must("topic", err)
	_, err = nc.SetTopicAttributes(ctx, &sns.SetTopicAttributesInput{TopicArn: topic.TopicArn, AttributeName: aws.String("Policy"), AttributeValue: pub("sns:Publish")})
	must("topic policy", err)
	_, err = nc.CreateTopic(ctx, &sns.CreateTopicInput{Name: aws.String("sealed-topic"), Attributes: map[string]string{"KmsMasterKeyId": "alias/aws/sns"}})
	must("sealed topic", err)

	// ELBv2: an internet-facing ALB with a plain HTTP listener.
	ec := ec2.NewFromConfig(cfg)
	vpc, err := ec.CreateVpc(ctx, &ec2.CreateVpcInput{CidrBlock: aws.String("10.20.0.0/16")})
	must("vpc", err)
	var subnets []string
	for i, az := range []string{"a", "b"} {
		sn, err := ec.CreateSubnet(ctx, &ec2.CreateSubnetInput{VpcId: vpc.Vpc.VpcId, CidrBlock: aws.String([]string{"10.20.1.0/24", "10.20.2.0/24"}[i]), AvailabilityZone: aws.String(region + az)})
		must("subnet", err)
		subnets = append(subnets, *sn.Subnet.SubnetId)
	}
	bc := elbv2.NewFromConfig(cfg)
	lb, err := bc.CreateLoadBalancer(ctx, &elbv2.CreateLoadBalancerInput{Name: aws.String("web-alb"), Subnets: subnets, Type: elbtypes.LoadBalancerTypeEnumApplication})
	must("alb", err)
	_, err = bc.CreateListener(ctx, &elbv2.CreateListenerInput{LoadBalancerArn: lb.LoadBalancers[0].LoadBalancerArn, Protocol: elbtypes.ProtocolEnumHttp, Port: aws.Int32(80),
		DefaultActions: []elbtypes.Action{{Type: elbtypes.ActionTypeEnumFixedResponse, FixedResponseConfig: &elbtypes.FixedResponseActionConfig{StatusCode: aws.String("200")}}}})
	must("listener", err)

	// ECR: a mutable repository without scanning and with a public policy, and a hardened one.
	rc := ecr.NewFromConfig(cfg)
	_, err = rc.CreateRepository(ctx, &ecr.CreateRepositoryInput{RepositoryName: aws.String("open-repo")})
	must("repo", err)
	_, err = rc.SetRepositoryPolicy(ctx, &ecr.SetRepositoryPolicyInput{RepositoryName: aws.String("open-repo"),
		PolicyText: aws.String(`{"Version":"2012-10-17","Statement":[{"Sid":"pull","Effect":"Allow","Principal":"*","Action":"ecr:BatchGetImage"}]}`)})
	must("repo policy", err)
	_, err = rc.CreateRepository(ctx, &ecr.CreateRepositoryInput{RepositoryName: aws.String("sealed-repo"), ImageTagMutability: ecrtypes.ImageTagMutabilityImmutable,
		ImageScanningConfiguration: &ecrtypes.ImageScanningConfiguration{ScanOnPush: true}})
	must("sealed repo", err)

	// EKS: a cluster with a public endpoint open to 0.0.0.0/0, no secrets encryption, no logs.
	_, err = eks.NewFromConfig(cfg).CreateCluster(ctx, &eks.CreateClusterInput{Name: aws.String("prod"), RoleArn: roleARN,
		ResourcesVpcConfig: &ekstypes.VpcConfigRequest{SubnetIds: subnets, EndpointPublicAccess: aws.Bool(true), PublicAccessCidrs: []string{"0.0.0.0/0"}}})
	must("eks", err)

	// GuardDuty and Config on, EBS encryption by default on.
	_, err = guardduty.NewFromConfig(cfg).CreateDetector(ctx, &guardduty.CreateDetectorInput{Enable: aws.Bool(true)})
	must("guardduty", err)
	_, err = s3.NewFromConfig(cfg).CreateBucket(ctx, &s3.CreateBucketInput{Bucket: aws.String("cspm-emu-config"),
		CreateBucketConfiguration: &s3types.CreateBucketConfiguration{LocationConstraint: s3types.BucketLocationConstraintEuCentral1}})
	must("config bucket", err)
	cc := configservice.NewFromConfig(cfg)
	_, err = cc.PutConfigurationRecorder(ctx, &configservice.PutConfigurationRecorderInput{ConfigurationRecorder: &cfgtypes.ConfigurationRecorder{
		Name: aws.String("default"), RoleARN: roleARN, RecordingGroup: &cfgtypes.RecordingGroup{AllSupported: true}}})
	must("recorder", err)
	_, err = cc.PutDeliveryChannel(ctx, &configservice.PutDeliveryChannelInput{DeliveryChannel: &cfgtypes.DeliveryChannel{Name: aws.String("default"), S3BucketName: aws.String("cspm-emu-config")}})
	must("delivery channel", err)
	_, err = cc.StartConfigurationRecorder(ctx, &configservice.StartConfigurationRecorderInput{ConfigurationRecorderName: aws.String("default")})
	must("start recorder", err)
	_, err = ec.EnableEbsEncryptionByDefault(ctx, &ec2.EnableEbsEncryptionByDefaultInput{})
	must("ebs default", err)

	// CloudFront: a distribution whose default behaviour allows plain HTTP.
	_, err = cloudfront.NewFromConfig(cfg).CreateDistribution(ctx, &cloudfront.CreateDistributionInput{DistributionConfig: &cftypes.DistributionConfig{
		CallerReference: aws.String("emu"), Comment: aws.String("emulator"), Enabled: aws.Bool(true),
		Origins: &cftypes.Origins{Quantity: aws.Int32(1), Items: []cftypes.Origin{{Id: aws.String("o"), DomainName: aws.String("cspm-emu-config.s3.amazonaws.com"),
			S3OriginConfig: &cftypes.S3OriginConfig{OriginAccessIdentity: aws.String("")}}}},
		// Managed cache policy "CachingDisabled" (AWS-published id).
		DefaultCacheBehavior: &cftypes.DefaultCacheBehavior{TargetOriginId: aws.String("o"), ViewerProtocolPolicy: cftypes.ViewerProtocolPolicyAllowAll,
			CachePolicyId: aws.String("4135ea2d-6df8-44a3-9df3-4b5a84be39ad")}}})
	must("distribution", err)

	// IAM account: a weak password policy and a console user without MFA, with a new access key.
	_, err = ic.UpdateAccountPasswordPolicy(ctx, &iam.UpdateAccountPasswordPolicyInput{MinimumPasswordLength: aws.Int32(8), PasswordReusePrevention: aws.Int32(24)})
	must("password policy", err)
	_, err = ic.CreateUser(ctx, &iam.CreateUserInput{UserName: aws.String("ana")})
	must("user", err)
	_, err = ic.CreateLoginProfile(ctx, &iam.CreateLoginProfileInput{UserName: aws.String("ana"), Password: aws.String("emulator-only-Passw0rd!")})
	must("login profile", err)
	_, err = ic.CreateAccessKey(ctx, &iam.CreateAccessKeyInput{UserName: aws.String("ana")})
	must("access key", err)
	_ = ec2types.Tag{}
}

func TestCoverageExtensionAgainstMoto(t *testing.T) {
	cfg := startMoto(t)
	seedMore(t, cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	services := []string{"aws.iam", "aws.ec2", "aws.kms", "aws.lambda", "aws.dynamodb", "aws.sqs", "aws.sns", "aws.elbv2",
		"aws.ecr", "aws.eks", "aws.guardduty", "aws.config", "aws.cloudfront"}
	sink := &awscol.SliceSink{}
	cov, err := awscol.New(awscol.NewSDKFactory(cfg)).Collect(ctx, awscol.Scope{AccountID: account, Regions: []string{region}, Services: services}, sink)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	for _, e := range cov {
		t.Logf("coverage %-16s %-14s %-9s pages=%d items=%d code=%s %s", e.Collector, e.Region, e.Status, e.Pages, e.Count, e.ErrorCode, e.Detail)
		if e.Status != domain.CoverageComplete {
			t.Errorf("%s/%s: %s %s %s", e.Collector, e.Region, e.Status, e.ErrorCode, e.Detail)
		}
	}
	eng, err := policy.NewDefault(ctx)
	if err != nil {
		t.Fatal(err)
	}
	base, err := config.DefaultBaseline()
	if err != nil {
		t.Fatal(err)
	}
	res, err := scan.New(eng).Run(ctx, scan.Input{Workspace: "emulator", SnapshotID: "emulator-c1", Provider: "aws", Scope: account,
		Records: sink.Records, Coverage: cov, Baseline: base, Now: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]domain.Status{}
	byName := map[string]string{}
	for _, r := range res.Resources {
		byName[r.Type+"|"+r.Name] = r.Key
	}
	for _, ev := range res.Evaluations {
		got[ev.ResourceKey+"|"+ev.PolicyID] = ev.Status
	}
	want := []struct {
		typ, name, policy string
		status            domain.Status
	}{
		{"aws.lambda.function", "open-fn", "LAMBDA-01", domain.StatusFail},
		{"aws.lambda.function", "open-fn", "LAMBDA-02", domain.StatusFail},
		{"aws.dynamodb.table", "orders", "DDB-01", domain.StatusPass},
		{"aws.dynamodb.table", "sessions", "DDB-01", domain.StatusFail},
		{"aws.sqs.queue", "open-q", "SQS-01", domain.StatusFail},
		{"aws.sqs.queue", "open-q", "SQS-02", domain.StatusFail},
		{"aws.sqs.queue", "private-q", "SQS-01", domain.StatusPass},
		{"aws.sqs.queue", "private-q", "SQS-02", domain.StatusPass},
		{"aws.sns.topic", "open-topic", "SNS-01", domain.StatusFail},
		{"aws.sns.topic", "open-topic", "SNS-02", domain.StatusFail},
		{"aws.sns.topic", "sealed-topic", "SNS-01", domain.StatusPass},
		{"aws.elbv2.load_balancer", "web-alb", "ELB-01", domain.StatusFail},
		{"aws.ecr.repository", "open-repo", "ECR-01", domain.StatusFail},
		{"aws.ecr.repository", "open-repo", "ECR-02", domain.StatusFail},
		{"aws.ecr.repository", "open-repo", "ECR-03", domain.StatusFail},
		{"aws.ecr.repository", "sealed-repo", "ECR-01", domain.StatusPass},
		{"aws.ecr.repository", "sealed-repo", "ECR-02", domain.StatusPass},
		{"aws.ecr.repository", "sealed-repo", "ECR-03", domain.StatusPass},
		{"aws.eks.cluster", "prod", "EKS-01", domain.StatusFail},
		{"aws.eks.cluster", "prod", "EKS-02", domain.StatusFail},
		{"aws.eks.cluster", "prod", "EKS-03", domain.StatusFail},
		{"aws.guardduty.region_status", "guardduty-" + region, "GD-01", domain.StatusPass},
		{"aws.config.region_status", "config-" + region, "CFG-01", domain.StatusPass},
		{"aws.ec2.account_settings", "ebs-defaults-" + region, "EC2-08", domain.StatusPass},
		{"aws.iam.password_policy", "password-policy", "IAM-07", domain.StatusFail},
		{"aws.iam.user", "ana", "IAM-10", domain.StatusFail},
		{"aws.iam.user", "ana", "IAM-11", domain.StatusPass},
	}
	for _, w := range want {
		k, ok := byName[w.typ+"|"+w.name]
		if !ok {
			t.Errorf("%s %s: not collected", w.typ, w.name)
			continue
		}
		if s := got[k+"|"+w.policy]; s != w.status {
			t.Errorf("%s on %s %s: got %q, want %s", w.policy, w.typ, w.name, s, w.status)
		}
	}
	// KMS keys and CloudFront carry generated ids: check them by content.
	kmsSeen := map[domain.Status]bool{}
	for _, r := range res.Resources {
		switch r.Type {
		case "aws.kms.key":
			kmsSeen[got[r.Key+"|KMS-01"]] = true
			kmsSeen[got[r.Key+"|KMS-02"]] = true
		case "aws.cloudfront.distribution":
			if s := got[r.Key+"|CF-01"]; s != domain.StatusFail {
				t.Errorf("CF-01 on the allow-all distribution: %q", s)
			}
		}
	}
	if !kmsSeen[domain.StatusPass] || !kmsSeen[domain.StatusFail] {
		t.Errorf("KMS verdicts: %v", kmsSeen)
	}
	t.Logf("%d resources, %d evaluations, %d findings", len(res.Resources), len(res.Evaluations), len(res.Findings))
}
