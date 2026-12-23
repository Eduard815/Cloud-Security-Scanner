//go:build emulator

// Package emulator runs the read-only AWS collector against Moto, an open-source
// AWS API emulator (motoserver/moto, pinned), in a local container:
//
//	go test -tags emulator -v ./tests/emulator/
//
// The collector is built with the production SDK factory: the SDK resolves the
// official AWS endpoints, and only this test's HTTP transport sends those requests
// to the emulator, keeping the Host header (so Moto routes them like AWS would).
// Resources are seeded in the emulator with write calls made by the test, never by
// the scanner. An emulator is not AWS: this checks requests, response parsing,
// normalization and rule verdicts; it is not live validation (LIVE_NOT_VALIDATED stays).
package emulator

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/cloudtrail"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/rds"
	rdstypes "github.com/aws/aws-sdk-go-v2/service/rds/types"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/aws-sdk-go-v2/service/s3control"
	s3ctypes "github.com/aws/aws-sdk-go-v2/service/s3control/types"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	awscol "cloud-security-scanner/internal/collect/aws"
	"cloud-security-scanner/internal/config"
	"cloud-security-scanner/internal/domain"
	"cloud-security-scanner/internal/policy"
	"cloud-security-scanner/internal/scan"
)

const (
	motoImage = "motoserver/moto:5.2.7" // pinned (ADR-0006)
	account   = "123456789012"          // Moto's fixed account id
	region    = "eu-central-1"
)

// redirect sends requests for *.amazonaws.com to the emulator and refuses anything else.
type redirect struct{ target *url.URL }

func (r redirect) RoundTrip(req *http.Request) (*http.Response, error) {
	if !strings.HasSuffix(req.URL.Hostname(), ".amazonaws.com") {
		return nil, fmt.Errorf("emulator transport: refused host %q", req.URL.Hostname())
	}
	out := req.Clone(req.Context())
	out.Host = req.URL.Host // Moto picks the service (and the bucket) from the Host header
	out.URL.Scheme, out.URL.Host = r.target.Scheme, r.target.Host
	return http.DefaultTransport.RoundTrip(out)
}

func startMoto(t *testing.T) aws.Config {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	c, err := testcontainers.Run(ctx, motoImage,
		testcontainers.WithExposedPorts("5000/tcp"),
		testcontainers.WithWaitStrategy(wait.ForHTTP("/moto-api/").WithPort("5000/tcp").WithStartupTimeout(2*time.Minute)))
	if c != nil {
		t.Cleanup(func() { _ = c.Terminate(context.Background()) })
	}
	if err != nil {
		if os.Getenv("CSPM_REQUIRE_DOCKER") == "true" {
			t.Fatalf("emulator required but unavailable: %v", err)
		}
		t.Skipf("Docker or the Moto image unavailable, emulator test NOT RUN: %v", err)
	}
	ep, err := c.PortEndpoint(ctx, "5000/tcp", "http")
	if err != nil {
		t.Fatal(err)
	}
	target, _ := url.Parse(ep)
	return aws.Config{
		Region:      region,
		Credentials: credentials.NewStaticCredentialsProvider("emulator", "emulator", ""),
		HTTPClient:  &http.Client{Transport: redirect{target: target}, Timeout: 30 * time.Second},
	}
}

type seeded struct {
	instanceID, sgID, plainVolume, encryptedVolume string
}

// seed creates a small account in the emulator: one hardened and one exposed
// resource per service where the rules can tell them apart.
func seed(t *testing.T, cfg aws.Config) seeded {
	t.Helper()
	ctx := context.Background()
	must := func(what string, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("seed %s: %v", what, err)
		}
	}
	tag := func(kv ...string) []s3types.Tag {
		var out []s3types.Tag
		for i := 0; i < len(kv); i += 2 {
			out = append(out, s3types.Tag{Key: aws.String(kv[i]), Value: aws.String(kv[i+1])})
		}
		return out
	}

	// S3: a hardened private bucket, a private bucket made public by its policy, the trail bucket.
	s3c := s3.NewFromConfig(cfg)
	for _, b := range []string{"cspm-emu-private", "cspm-emu-open", "cspm-emu-trail"} {
		_, err := s3c.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: aws.String(b),
			CreateBucketConfiguration: &s3types.CreateBucketConfiguration{LocationConstraint: s3types.BucketLocationConstraintEuCentral1}})
		must("bucket "+b, err)
	}
	_, err := s3c.PutPublicAccessBlock(ctx, &s3.PutPublicAccessBlockInput{Bucket: aws.String("cspm-emu-private"),
		PublicAccessBlockConfiguration: &s3types.PublicAccessBlockConfiguration{BlockPublicAcls: aws.Bool(true), IgnorePublicAcls: aws.Bool(true),
			BlockPublicPolicy: aws.Bool(true), RestrictPublicBuckets: aws.Bool(true)}})
	must("bucket public access block", err)
	_, err = s3c.PutBucketVersioning(ctx, &s3.PutBucketVersioningInput{Bucket: aws.String("cspm-emu-private"),
		VersioningConfiguration: &s3types.VersioningConfiguration{Status: s3types.BucketVersioningStatusEnabled}})
	must("versioning", err)
	_, err = s3c.PutBucketEncryption(ctx, &s3.PutBucketEncryptionInput{Bucket: aws.String("cspm-emu-private"),
		ServerSideEncryptionConfiguration: &s3types.ServerSideEncryptionConfiguration{Rules: []s3types.ServerSideEncryptionRule{{
			ApplyServerSideEncryptionByDefault: &s3types.ServerSideEncryptionByDefault{SSEAlgorithm: s3types.ServerSideEncryptionAwsKms}}}}})
	must("encryption", err)
	_, err = s3c.PutBucketOwnershipControls(ctx, &s3.PutBucketOwnershipControlsInput{Bucket: aws.String("cspm-emu-private"),
		OwnershipControls: &s3types.OwnershipControls{Rules: []s3types.OwnershipControlsRule{{ObjectOwnership: s3types.ObjectOwnershipBucketOwnerEnforced}}}})
	must("ownership", err)
	_, err = s3c.PutBucketTagging(ctx, &s3.PutBucketTaggingInput{Bucket: aws.String("cspm-emu-private"),
		Tagging: &s3types.Tagging{TagSet: tag("owner", "data-team", "cspm:visibility", "private", "cspm:criticality", "critical")}})
	must("tags private", err)
	_, err = s3c.PutBucketPolicy(ctx, &s3.PutBucketPolicyInput{Bucket: aws.String("cspm-emu-open"), Policy: aws.String(
		`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::cspm-emu-open/*"}]}`)})
	must("public policy", err)
	_, err = s3c.PutBucketTagging(ctx, &s3.PutBucketTaggingInput{Bucket: aws.String("cspm-emu-open"),
		Tagging: &s3types.Tagging{TagSet: tag("cspm:visibility", "private")}})
	must("tags open", err)
	_, err = s3control.NewFromConfig(cfg).PutPublicAccessBlock(ctx, &s3control.PutPublicAccessBlockInput{AccountId: aws.String(account),
		PublicAccessBlockConfiguration: &s3ctypes.PublicAccessBlockConfiguration{BlockPublicAcls: aws.Bool(true), IgnorePublicAcls: aws.Bool(true),
			BlockPublicPolicy: aws.Bool(false), RestrictPublicBuckets: aws.Bool(false)}})
	must("account public access block", err)

	// IAM: a workload role read-only on one bucket (needs a boundary by its path), a role anyone may assume with "*" on "*".
	ic := iam.NewFromConfig(cfg)
	_, err = ic.CreateRole(ctx, &iam.CreateRoleInput{RoleName: aws.String("web-role"), Path: aws.String("/workload/"),
		AssumeRolePolicyDocument: aws.String(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}]}`)})
	must("web-role", err)
	pol, err := ic.CreatePolicy(ctx, &iam.CreatePolicyInput{PolicyName: aws.String("web-read"),
		PolicyDocument: aws.String(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::cspm-emu-private/*"}]}`)})
	must("policy", err)
	_, err = ic.AttachRolePolicy(ctx, &iam.AttachRolePolicyInput{RoleName: aws.String("web-role"), PolicyArn: pol.Policy.Arn})
	must("attach", err)
	_, err = ic.CreateRole(ctx, &iam.CreateRoleInput{RoleName: aws.String("anyone-role"),
		AssumeRolePolicyDocument: aws.String(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole"}]}`)})
	must("anyone-role", err)
	_, err = ic.PutRolePolicy(ctx, &iam.PutRolePolicyInput{RoleName: aws.String("anyone-role"), PolicyName: aws.String("everything"),
		PolicyDocument: aws.String(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}`)})
	must("inline", err)
	// The private bucket's policy denies the over-privileged role: the IAM
	// evaluator must read it and drop that role's grant.
	_, err = s3c.PutBucketPolicy(ctx, &s3.PutBucketPolicyInput{Bucket: aws.String("cspm-emu-private"), Policy: aws.String(
		`{"Version":"2012-10-17","Statement":[{"Sid":"NotAnyone","Effect":"Deny","Principal":{"AWS":"arn:aws:iam::` + account +
			`:role/anyone-role"},"Action":"s3:GetObject","Resource":"arn:aws:s3:::cspm-emu-private/*"}]}`)})
	must("private policy", err)
	_, err = ic.CreateInstanceProfile(ctx, &iam.CreateInstanceProfileInput{InstanceProfileName: aws.String("web-profile")})
	must("instance profile", err)
	_, err = ic.AddRoleToInstanceProfile(ctx, &iam.AddRoleToInstanceProfileInput{InstanceProfileName: aws.String("web-profile"), RoleName: aws.String("web-role")})
	must("profile role", err)

	// EC2: SSH open to the Internet, an instance that allows IMDSv1, an unencrypted and an encrypted volume.
	ec := ec2.NewFromConfig(cfg)
	vpc, err := ec.CreateVpc(ctx, &ec2.CreateVpcInput{CidrBlock: aws.String("10.0.0.0/16")})
	must("vpc", err)
	sub, err := ec.CreateSubnet(ctx, &ec2.CreateSubnetInput{VpcId: vpc.Vpc.VpcId, CidrBlock: aws.String("10.0.1.0/24"), AvailabilityZone: aws.String(region + "a")})
	must("subnet", err)
	sg, err := ec.CreateSecurityGroup(ctx, &ec2.CreateSecurityGroupInput{GroupName: aws.String("web-sg"), Description: aws.String("web"), VpcId: vpc.Vpc.VpcId})
	must("security group", err)
	_, err = ec.AuthorizeSecurityGroupIngress(ctx, &ec2.AuthorizeSecurityGroupIngressInput{GroupId: sg.GroupId, IpPermissions: []ec2types.IpPermission{{
		IpProtocol: aws.String("tcp"), FromPort: aws.Int32(22), ToPort: aws.Int32(22), IpRanges: []ec2types.IpRange{{CidrIp: aws.String("0.0.0.0/0")}}}}})
	must("ingress", err)
	imgs, err := ec.DescribeImages(ctx, &ec2.DescribeImagesInput{Owners: []string{"amazon"}})
	must("images", err)
	if len(imgs.Images) == 0 {
		t.Fatal("the emulator lists no AMI")
	}
	inst, err := ec.RunInstances(ctx, &ec2.RunInstancesInput{ImageId: imgs.Images[0].ImageId, MinCount: aws.Int32(1), MaxCount: aws.Int32(1),
		InstanceType: ec2types.InstanceTypeT3Micro, SubnetId: sub.Subnet.SubnetId, SecurityGroupIds: []string{*sg.GroupId},
		IamInstanceProfile: &ec2types.IamInstanceProfileSpecification{Name: aws.String("web-profile")},
		MetadataOptions:    &ec2types.InstanceMetadataOptionsRequest{HttpTokens: ec2types.HttpTokensStateOptional, HttpEndpoint: ec2types.InstanceMetadataEndpointStateEnabled},
		TagSpecifications: []ec2types.TagSpecification{{ResourceType: ec2types.ResourceTypeInstance, Tags: []ec2types.Tag{
			{Key: aws.String("owner"), Value: aws.String("web-team")}, {Key: aws.String("cspm:visibility"), Value: aws.String("private")}}}}})
	must("instance", err)
	plain, err := ec.CreateVolume(ctx, &ec2.CreateVolumeInput{AvailabilityZone: aws.String(region + "a"), Size: aws.Int32(8)})
	must("volume", err)
	enc, err := ec.CreateVolume(ctx, &ec2.CreateVolumeInput{AvailabilityZone: aws.String(region + "a"), Size: aws.Int32(8), Encrypted: aws.Bool(true)})
	must("encrypted volume", err)

	// RDS: a database declared private and critical, but public, unencrypted, 1-day backups, no deletion protection.
	_, err = rds.NewFromConfig(cfg).CreateDBInstance(ctx, &rds.CreateDBInstanceInput{DBInstanceIdentifier: aws.String("cspm-emu-db"),
		DBInstanceClass: aws.String("db.t3.micro"), Engine: aws.String("postgres"), AllocatedStorage: aws.Int32(20),
		MasterUsername: aws.String("emulator"), MasterUserPassword: aws.String("emulator-only"),
		PubliclyAccessible: aws.Bool(true), StorageEncrypted: aws.Bool(false), BackupRetentionPeriod: aws.Int32(1), DeletionProtection: aws.Bool(false),
		Tags: []rdstypes.Tag{{Key: aws.String("cspm:visibility"), Value: aws.String("private")}, {Key: aws.String("cspm:criticality"), Value: aws.String("critical")}}})
	must("database", err)

	// CloudTrail: the designated trail, multi-region, with log file validation, logging.
	ct := cloudtrail.NewFromConfig(cfg)
	_, err = ct.CreateTrail(ctx, &cloudtrail.CreateTrailInput{Name: aws.String("org-trail"), S3BucketName: aws.String("cspm-emu-trail"),
		IsMultiRegionTrail: aws.Bool(true), EnableLogFileValidation: aws.Bool(true)})
	must("trail", err)
	_, err = ct.StartLogging(ctx, &cloudtrail.StartLoggingInput{Name: aws.String("org-trail")})
	must("start logging", err)

	return seeded{instanceID: *inst.Instances[0].InstanceId, sgID: *sg.GroupId, plainVolume: *plain.VolumeId, encryptedVolume: *enc.VolumeId}
}

func TestCollectorAgainstMoto(t *testing.T) {
	cfg := startMoto(t)
	ids := seed(t, cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	col := awscol.New(awscol.NewSDKFactory(cfg))
	if _, err := col.VerifyIdentity(ctx, "999988887777"); err == nil {
		t.Fatal("a different declared account must be refused")
	}
	sink := &awscol.SliceSink{}
	cov, err := col.Collect(ctx, awscol.Scope{AccountID: account, Regions: []string{region}}, sink)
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
	res, err := scan.New(eng).Run(ctx, scan.Input{Workspace: "emulator", SnapshotID: "emulator", Provider: "aws", Scope: account,
		Records: sink.Records, Coverage: cov, Baseline: base, Now: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]domain.Status{}
	for _, ev := range res.Evaluations {
		got[ev.ResourceKey+"|"+ev.PolicyID] = ev.Status
	}
	key := func(typ, id string) string {
		r := region
		if strings.HasPrefix(typ, "aws.iam.") || typ == "aws.s3.account_public_access_block" {
			r = "global"
		}
		return domain.ResourceKey("aws", account, r, typ, id)
	}
	want := []struct {
		typ, id, policy string
		status          domain.Status
	}{
		{"aws.s3.bucket", "cspm-emu-private", "S3-01", domain.StatusPass},
		{"aws.s3.bucket", "cspm-emu-private", "S3-04", domain.StatusPass},
		{"aws.s3.bucket", "cspm-emu-private", "S3-05", domain.StatusPass},
		{"aws.s3.bucket", "cspm-emu-private", "S3-06", domain.StatusPass},
		{"aws.s3.bucket", "cspm-emu-private", "S3-07", domain.StatusPass},
		{"aws.s3.bucket", "cspm-emu-open", "S3-01", domain.StatusFail},
		{"aws.s3.bucket", "cspm-emu-open", "S3-03", domain.StatusFail},
		{"aws.s3.bucket", "cspm-emu-open", "S3-07", domain.StatusFail},
		{"aws.s3.account_public_access_block", account, "S3-02", domain.StatusFail},
		{"aws.ec2.security_group", ids.sgID, "EC2-04", domain.StatusFail},
		{"aws.ec2.instance", ids.instanceID, "EC2-02", domain.StatusFail},
		{"aws.ec2.volume", ids.plainVolume, "EC2-03", domain.StatusFail},
		{"aws.ec2.volume", ids.encryptedVolume, "EC2-03", domain.StatusPass},
		{"aws.iam.role", "web-role", "IAM-02", domain.StatusFail},
		{"aws.iam.role", "anyone-role", "IAM-03", domain.StatusFail},
		{"aws.rds.instance", "cspm-emu-db", "RDS-01", domain.StatusFail},
		{"aws.rds.instance", "cspm-emu-db", "RDS-02", domain.StatusFail},
		{"aws.rds.instance", "cspm-emu-db", "RDS-03", domain.StatusFail},
		{"aws.rds.instance", "cspm-emu-db", "RDS-04", domain.StatusFail},
		{"aws.cloudtrail.trail", "org-trail", "CT-01", domain.StatusPass},
		{"aws.cloudtrail.trail", "org-trail", "CT-02", domain.StatusPass},
		{"aws.cloudtrail.trail", "org-trail", "CT-03", domain.StatusPass},
	}
	for _, w := range want {
		k := key(w.typ, w.id) + "|" + w.policy
		if s, ok := got[k]; !ok || s != w.status {
			t.Errorf("%s %s on %s: got %q, want %s", w.policy, w.typ, w.id, s, w.status)
		}
	}
	// Bucket policies are read, and the IAM evaluator applies them.
	for _, r := range res.Resources {
		if r.Type == "aws.s3.bucket" && r.FieldStates["policy"] != domain.FieldKnown {
			t.Errorf("bucket %s: policy %s", r.NativeID, r.FieldStates["policy"])
		}
	}
	rel := map[string]domain.RelationState{}
	for _, r := range res.Relations {
		rel[r.From+">"+r.To+">"+r.Kind] = r.State
	}
	grants := []struct {
		role, bucket string
		want         domain.RelationState
	}{
		{"web-role", "cspm-emu-private", domain.RelInferred}, // identity policy, no deny
		{"web-role", "cspm-emu-open", domain.RelInferred},    // public bucket policy
		{"anyone-role", "cspm-emu-open", domain.RelInferred},
		{"anyone-role", "cspm-emu-private", ""}, // explicit deny in the bucket policy
	}
	for _, g := range grants {
		got := rel[key("aws.iam.role", g.role)+">"+key("aws.s3.bucket", g.bucket)+">POLICY_GRANTS"]
		if got != g.want {
			t.Errorf("POLICY_GRANTS %s -> %s: %q, want %q", g.role, g.bucket, got, g.want)
		}
	}
	t.Logf("%d resources, %d evaluations, %d findings, %d potential paths, status %s",
		len(res.Resources), len(res.Evaluations), len(res.Findings), len(res.Paths.Paths), res.Status)
}
