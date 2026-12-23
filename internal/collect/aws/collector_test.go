package aws

// These are unit tests on SDK output fixtures (typed SDK responses served by
// in-memory fakes). They are not live AWS tests; the live smoke test is
// tests/integration/aws_live_test.go and runs only with explicit credentials.

import (
	"context"
	"errors"
	"net/url"
	"strconv"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudtrail"
	cttypes "github.com/aws/aws-sdk-go-v2/service/cloudtrail/types"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/aws/aws-sdk-go-v2/service/rds"
	rdstypes "github.com/aws/aws-sdk-go-v2/service/rds/types"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/aws-sdk-go-v2/service/s3control"
	s3ctltypes "github.com/aws/aws-sdk-go-v2/service/s3control/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"

	"cloud-security-scanner/internal/domain"
	"cloud-security-scanner/internal/normalize"
)

const acct = "111122223333"

func apiErr(code string) error { return &smithy.GenericAPIError{Code: code, Message: "fixture"} }

type fakes struct {
	account string
	deny    map[string]bool
	ec2     *fakeEC2
	s3      *fakeS3
	iam     *fakeIAM
	rds     *fakeRDS
	ct      fakeCT
}

func (f *fakes) STS() STSAPI                     { return fakeSTS{f.account} }
func (f *fakes) IAM() IAMAPI                     { return f.iam }
func (f *fakes) S3Control() S3ControlAPI         { return fakeS3Control{f.deny} }
func (f *fakes) S3(string) S3API                 { return f.s3 }
func (f *fakes) EC2(string) EC2API               { return f.ec2 }
func (f *fakes) RDS(string) RDSAPI               { return f.rds }
func (f *fakes) CloudTrail(string) CloudTrailAPI { return f.ct }

type fakeSTS struct{ account string }

func (s fakeSTS) GetCallerIdentity(context.Context, *sts.GetCallerIdentityInput, ...func(*sts.Options)) (*sts.GetCallerIdentityOutput, error) {
	return &sts.GetCallerIdentityOutput{Account: aws.String(s.account), Arn: aws.String("arn:aws:sts::" + s.account + ":assumed-role/cspm-readonly/s")}, nil
}

type fakeS3Control struct{ deny map[string]bool }

func (f fakeS3Control) GetPublicAccessBlock(context.Context, *s3control.GetPublicAccessBlockInput, ...func(*s3control.Options)) (*s3control.GetPublicAccessBlockOutput, error) {
	if f.deny["s3control"] {
		return nil, apiErr("AccessDenied")
	}
	t := true
	return &s3control.GetPublicAccessBlockOutput{PublicAccessBlockConfiguration: &s3ctltypes.PublicAccessBlockConfiguration{BlockPublicAcls: &t, IgnorePublicAcls: &t, BlockPublicPolicy: &t, RestrictPublicBuckets: &t}}, nil
}

func idx(tok *string) int {
	if tok == nil {
		return 0
	}
	i, _ := strconv.Atoi(*tok)
	return i
}

func next(i, n int) *string {
	if i+1 >= n {
		return nil
	}
	return aws.String(strconv.Itoa(i + 1))
}

type fakeEC2 struct {
	instances  [][]ec2types.Instance
	volumes    [][]ec2types.Volume
	sgs        []ec2types.SecurityGroup
	loopTokens bool
	deny       map[string]bool
	calls      map[string]int
}

func (f *fakeEC2) count(op string) {
	if f.calls == nil {
		f.calls = map[string]int{}
	}
	f.calls[op]++
}

func (f *fakeEC2) DescribeInstances(_ context.Context, in *ec2.DescribeInstancesInput, _ ...func(*ec2.Options)) (*ec2.DescribeInstancesOutput, error) {
	f.count("instances")
	if f.deny["instances"] {
		return nil, apiErr("UnauthorizedOperation")
	}
	if f.loopTokens {
		return &ec2.DescribeInstancesOutput{NextToken: aws.String("same")}, nil
	}
	i := idx(in.NextToken)
	if len(f.instances) == 0 {
		return &ec2.DescribeInstancesOutput{}, nil
	}
	return &ec2.DescribeInstancesOutput{Reservations: []ec2types.Reservation{{Instances: f.instances[i]}}, NextToken: next(i, len(f.instances))}, nil
}
func (f *fakeEC2) DescribeVolumes(_ context.Context, in *ec2.DescribeVolumesInput, _ ...func(*ec2.Options)) (*ec2.DescribeVolumesOutput, error) {
	f.count("volumes")
	i := idx(in.NextToken)
	if len(f.volumes) == 0 {
		return &ec2.DescribeVolumesOutput{}, nil
	}
	return &ec2.DescribeVolumesOutput{Volumes: f.volumes[i], NextToken: next(i, len(f.volumes))}, nil
}
func (f *fakeEC2) DescribeSecurityGroups(context.Context, *ec2.DescribeSecurityGroupsInput, ...func(*ec2.Options)) (*ec2.DescribeSecurityGroupsOutput, error) {
	return &ec2.DescribeSecurityGroupsOutput{SecurityGroups: f.sgs}, nil
}
func (f *fakeEC2) DescribeSubnets(context.Context, *ec2.DescribeSubnetsInput, ...func(*ec2.Options)) (*ec2.DescribeSubnetsOutput, error) {
	return &ec2.DescribeSubnetsOutput{Subnets: []ec2types.Subnet{{SubnetId: aws.String("subnet-1"), VpcId: aws.String("vpc-1"), MapPublicIpOnLaunch: aws.Bool(true)}}}, nil
}
func (f *fakeEC2) DescribeVpcs(context.Context, *ec2.DescribeVpcsInput, ...func(*ec2.Options)) (*ec2.DescribeVpcsOutput, error) {
	return &ec2.DescribeVpcsOutput{Vpcs: []ec2types.Vpc{{VpcId: aws.String("vpc-1"), IsDefault: aws.Bool(false)}}}, nil
}
func (f *fakeEC2) DescribeRouteTables(context.Context, *ec2.DescribeRouteTablesInput, ...func(*ec2.Options)) (*ec2.DescribeRouteTablesOutput, error) {
	return &ec2.DescribeRouteTablesOutput{RouteTables: []ec2types.RouteTable{{RouteTableId: aws.String("rtb-1"), VpcId: aws.String("vpc-1"),
		Routes: []ec2types.Route{{DestinationCidrBlock: aws.String("0.0.0.0/0"), GatewayId: aws.String("igw-1")}}}}}, nil
}
func (f *fakeEC2) DescribeInternetGateways(context.Context, *ec2.DescribeInternetGatewaysInput, ...func(*ec2.Options)) (*ec2.DescribeInternetGatewaysOutput, error) {
	return &ec2.DescribeInternetGatewaysOutput{InternetGateways: []ec2types.InternetGateway{{InternetGatewayId: aws.String("igw-1"), Attachments: []ec2types.InternetGatewayAttachment{{VpcId: aws.String("vpc-1")}}}}}, nil
}
func (f *fakeEC2) DescribeNetworkAcls(context.Context, *ec2.DescribeNetworkAclsInput, ...func(*ec2.Options)) (*ec2.DescribeNetworkAclsOutput, error) {
	return &ec2.DescribeNetworkAclsOutput{}, nil
}
func (f *fakeEC2) DescribeNetworkInterfaces(context.Context, *ec2.DescribeNetworkInterfacesInput, ...func(*ec2.Options)) (*ec2.DescribeNetworkInterfacesOutput, error) {
	return &ec2.DescribeNetworkInterfacesOutput{}, nil
}

type fakeS3 struct {
	buckets   []s3types.Bucket
	deny      map[string]bool
	locations map[string]string // GetBucketLocation answers for buckets listed without BucketRegion
}

func (f *fakeS3) GetBucketLocation(_ context.Context, in *s3.GetBucketLocationInput, _ ...func(*s3.Options)) (*s3.GetBucketLocationOutput, error) {
	if f.deny["location:"+*in.Bucket] {
		return nil, apiErr("AccessDenied")
	}
	return &s3.GetBucketLocationOutput{LocationConstraint: s3types.BucketLocationConstraint(f.locations[*in.Bucket])}, nil
}

func (f *fakeS3) ListBuckets(context.Context, *s3.ListBucketsInput, ...func(*s3.Options)) (*s3.ListBucketsOutput, error) {
	return &s3.ListBucketsOutput{Buckets: f.buckets}, nil
}
func (f *fakeS3) GetPublicAccessBlock(_ context.Context, in *s3.GetPublicAccessBlockInput, _ ...func(*s3.Options)) (*s3.GetPublicAccessBlockOutput, error) {
	if f.deny["pab:"+*in.Bucket] {
		return nil, apiErr("AccessDenied")
	}
	return nil, apiErr("NoSuchPublicAccessBlockConfiguration")
}
func (f *fakeS3) GetBucketPolicyStatus(context.Context, *s3.GetBucketPolicyStatusInput, ...func(*s3.Options)) (*s3.GetBucketPolicyStatusOutput, error) {
	return nil, apiErr("NoSuchBucketPolicy")
}
func (f *fakeS3) GetBucketPolicy(context.Context, *s3.GetBucketPolicyInput, ...func(*s3.Options)) (*s3.GetBucketPolicyOutput, error) {
	return nil, apiErr("NoSuchBucketPolicy")
}
func (f *fakeS3) GetBucketVersioning(context.Context, *s3.GetBucketVersioningInput, ...func(*s3.Options)) (*s3.GetBucketVersioningOutput, error) {
	return &s3.GetBucketVersioningOutput{}, nil
}
func (f *fakeS3) GetBucketEncryption(_ context.Context, in *s3.GetBucketEncryptionInput, _ ...func(*s3.Options)) (*s3.GetBucketEncryptionOutput, error) {
	if f.deny["noenc:"+*in.Bucket] {
		return nil, apiErr("ServerSideEncryptionConfigurationNotFoundError")
	}
	return &s3.GetBucketEncryptionOutput{ServerSideEncryptionConfiguration: &s3types.ServerSideEncryptionConfiguration{Rules: []s3types.ServerSideEncryptionRule{
		{ApplyServerSideEncryptionByDefault: &s3types.ServerSideEncryptionByDefault{SSEAlgorithm: s3types.ServerSideEncryptionAes256}}}}}, nil
}
func (f *fakeS3) GetBucketOwnershipControls(context.Context, *s3.GetBucketOwnershipControlsInput, ...func(*s3.Options)) (*s3.GetBucketOwnershipControlsOutput, error) {
	return nil, apiErr("OwnershipControlsNotFoundError")
}
func (f *fakeS3) GetBucketTagging(context.Context, *s3.GetBucketTaggingInput, ...func(*s3.Options)) (*s3.GetBucketTaggingOutput, error) {
	return nil, apiErr("NoSuchTagSet")
}

type fakeIAM struct{ denyInline bool }

func (f *fakeIAM) ListRoles(context.Context, *iam.ListRolesInput, ...func(*iam.Options)) (*iam.ListRolesOutput, error) {
	trust := url.QueryEscape(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}]}`)
	return &iam.ListRolesOutput{Roles: []iamtypes.Role{{RoleName: aws.String("web-role"), Arn: aws.String("arn:aws:iam::" + acct + ":role/web-role"), Path: aws.String("/"), AssumeRolePolicyDocument: aws.String(trust)}}}, nil
}
func (f *fakeIAM) GetRole(context.Context, *iam.GetRoleInput, ...func(*iam.Options)) (*iam.GetRoleOutput, error) {
	return &iam.GetRoleOutput{Role: &iamtypes.Role{Tags: []iamtypes.Tag{{Key: aws.String("owner"), Value: aws.String("web")}}}}, nil
}
func (f *fakeIAM) ListAttachedRolePolicies(context.Context, *iam.ListAttachedRolePoliciesInput, ...func(*iam.Options)) (*iam.ListAttachedRolePoliciesOutput, error) {
	return &iam.ListAttachedRolePoliciesOutput{AttachedPolicies: []iamtypes.AttachedPolicy{{PolicyArn: aws.String("arn:aws:iam::" + acct + ":policy/read")}}}, nil
}
func (f *fakeIAM) ListRolePolicies(context.Context, *iam.ListRolePoliciesInput, ...func(*iam.Options)) (*iam.ListRolePoliciesOutput, error) {
	if f.denyInline {
		return nil, apiErr("AccessDenied")
	}
	return &iam.ListRolePoliciesOutput{PolicyNames: []string{"inline"}}, nil
}
func (f *fakeIAM) GetRolePolicy(context.Context, *iam.GetRolePolicyInput, ...func(*iam.Options)) (*iam.GetRolePolicyOutput, error) {
	return &iam.GetRolePolicyOutput{PolicyDocument: aws.String(url.QueryEscape(`{"Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::data/*"}]}`))}, nil
}
func (f *fakeIAM) ListPolicies(context.Context, *iam.ListPoliciesInput, ...func(*iam.Options)) (*iam.ListPoliciesOutput, error) {
	return &iam.ListPoliciesOutput{Policies: []iamtypes.Policy{{PolicyName: aws.String("read"), Arn: aws.String("arn:aws:iam::" + acct + ":policy/read"), DefaultVersionId: aws.String("v2")}}}, nil
}
func (f *fakeIAM) GetPolicyVersion(context.Context, *iam.GetPolicyVersionInput, ...func(*iam.Options)) (*iam.GetPolicyVersionOutput, error) {
	return &iam.GetPolicyVersionOutput{PolicyVersion: &iamtypes.PolicyVersion{Document: aws.String(url.QueryEscape(`{"Statement":[{"Effect":"Allow","Action":"s3:List*","Resource":"*"}]}`))}}, nil
}
func (f *fakeIAM) ListInstanceProfiles(context.Context, *iam.ListInstanceProfilesInput, ...func(*iam.Options)) (*iam.ListInstanceProfilesOutput, error) {
	return &iam.ListInstanceProfilesOutput{InstanceProfiles: []iamtypes.InstanceProfile{{InstanceProfileName: aws.String("web-profile"), Arn: aws.String("arn:aws:iam::" + acct + ":instance-profile/web-profile"),
		Roles: []iamtypes.Role{{RoleName: aws.String("web-role")}}}}}, nil
}

type fakeRDS struct{ deny bool }

func (f *fakeRDS) DescribeDBInstances(context.Context, *rds.DescribeDBInstancesInput, ...func(*rds.Options)) (*rds.DescribeDBInstancesOutput, error) {
	if f.deny {
		return nil, apiErr("AccessDenied")
	}
	return &rds.DescribeDBInstancesOutput{DBInstances: []rdstypes.DBInstance{{DBInstanceIdentifier: aws.String("orders"), PubliclyAccessible: aws.Bool(false),
		StorageEncrypted: aws.Bool(true), BackupRetentionPeriod: aws.Int32(7), DeletionProtection: aws.Bool(true), Engine: aws.String("postgres")}}}, nil
}

type fakeCT struct{}

func (fakeCT) DescribeTrails(context.Context, *cloudtrail.DescribeTrailsInput, ...func(*cloudtrail.Options)) (*cloudtrail.DescribeTrailsOutput, error) {
	return &cloudtrail.DescribeTrailsOutput{TrailList: []cttypes.Trail{{Name: aws.String("org-trail"), TrailARN: aws.String("arn:aws:cloudtrail:eu-central-1:" + acct + ":trail/org-trail"),
		HomeRegion: aws.String("eu-central-1"), IsMultiRegionTrail: aws.Bool(true), LogFileValidationEnabled: aws.Bool(true)}}}, nil
}
func (fakeCT) GetTrailStatus(context.Context, *cloudtrail.GetTrailStatusInput, ...func(*cloudtrail.Options)) (*cloudtrail.GetTrailStatusOutput, error) {
	return &cloudtrail.GetTrailStatusOutput{IsLogging: aws.Bool(true)}, nil
}

func newFakes() *fakes {
	return &fakes{
		account: acct, deny: map[string]bool{},
		ec2: &fakeEC2{
			instances: [][]ec2types.Instance{{{InstanceId: aws.String("i-1"), PublicIpAddress: aws.String("203.0.113.10"), SubnetId: aws.String("subnet-1"), VpcId: aws.String("vpc-1"),
				SecurityGroups:     []ec2types.GroupIdentifier{{GroupId: aws.String("sg-1")}},
				IamInstanceProfile: &ec2types.IamInstanceProfile{Arn: aws.String("arn:aws:iam::" + acct + ":instance-profile/web-profile")},
				MetadataOptions:    &ec2types.InstanceMetadataOptionsResponse{HttpTokens: ec2types.HttpTokensStateOptional, HttpEndpoint: ec2types.InstanceMetadataEndpointStateEnabled},
				State:              &ec2types.InstanceState{Name: ec2types.InstanceStateNameRunning}}}},
			volumes: [][]ec2types.Volume{{{VolumeId: aws.String("vol-1"), Encrypted: aws.Bool(false)}}, {{VolumeId: aws.String("vol-2"), Encrypted: aws.Bool(true)}}},
			sgs: []ec2types.SecurityGroup{{GroupId: aws.String("sg-1"), GroupName: aws.String("web"), VpcId: aws.String("vpc-1"),
				IpPermissions: []ec2types.IpPermission{{IpProtocol: aws.String("tcp"), FromPort: aws.Int32(22), ToPort: aws.Int32(22), IpRanges: []ec2types.IpRange{{CidrIp: aws.String("0.0.0.0/0")}}}}}},
		},
		s3:  &fakeS3{buckets: []s3types.Bucket{{Name: aws.String("data"), BucketRegion: aws.String("eu-central-1")}, {Name: aws.String("far"), BucketRegion: aws.String("ap-south-1")}}, deny: map[string]bool{}},
		iam: &fakeIAM{}, rds: &fakeRDS{}, ct: fakeCT{},
	}
}

var scope = Scope{AccountID: acct, Regions: []string{"eu-central-1"}}

func collect(t *testing.T, f *fakes) ([]domain.RawRecord, domain.Coverage, error) {
	t.Helper()
	c := New(f)
	c.Now = func() time.Time { return time.Unix(0, 0) }
	sink := &SliceSink{}
	cov, err := c.Collect(context.Background(), scope, sink)
	return sink.Records, cov, err
}

func covFor(cov domain.Coverage, collector, region string) domain.CoverageEntry {
	for _, e := range cov {
		if e.Collector == collector && e.Region == region {
			return e
		}
	}
	return domain.CoverageEntry{}
}

func TestIdentityMismatchStopsBeforeCollecting(t *testing.T) {
	f := newFakes()
	f.account = "999988887777"
	recs, _, err := collect(t, f)
	if !errors.Is(err, ErrAccountMismatch) || len(recs) != 0 {
		t.Fatalf("want ErrAccountMismatch and no records, got %v (%d records)", err, len(recs))
	}
}

func TestCollectNormalizesAndCoversEverything(t *testing.T) {
	recs, cov, err := collect(t, newFakes())
	if err != nil {
		t.Fatal(err)
	}
	n := normalize.New()
	types := map[string]int{}
	byKey := map[string]domain.Resource{}
	for _, r := range recs {
		res, _, err := n.Normalize(r)
		if err != nil {
			t.Fatalf("record %s %s does not normalize: %v", r.Type, r.NativeID, err)
		}
		types[r.Type]++
		byKey[res.Key] = res
	}
	for _, typ := range []string{"aws.ec2.instance", "aws.ec2.volume", "aws.ec2.security_group", "aws.s3.bucket", "aws.s3.account_public_access_block", "aws.iam.role", "aws.iam.policy", "aws.iam.instance_profile", "aws.rds.instance", "aws.cloudtrail.trail"} {
		if types[typ] == 0 {
			t.Errorf("no %s collected", typ)
		}
	}
	if types["aws.ec2.volume"] != 2 {
		t.Errorf("volumes over 2 pages: got %d", types["aws.ec2.volume"])
	}
	if types["aws.s3.bucket"] != 1 {
		t.Errorf("bucket outside allowed regions must be skipped, got %d buckets", types["aws.s3.bucket"])
	}
	b := byKey["aws:"+acct+":eu-central-1:aws.s3.bucket:data"]
	if b.FieldStates["public_access_block.block_public_acls"] != domain.FieldKnown || b.Attributes["public_access_block"].(map[string]any)["block_public_acls"] != false {
		t.Error("NoSuchPublicAccessBlockConfiguration must be observed as disabled (KNOWN false)")
	}
	if b.Attributes["ownership"].(map[string]any)["object_ownership"] != "NOT_CONFIGURED" {
		t.Error("missing ownership controls must be NOT_CONFIGURED")
	}
	role := byKey["aws:"+acct+":global:aws.iam.role:web-role"]
	if role.FieldStates["inline_policies"] != domain.FieldKnown || role.FieldStates["trust_policy"] != domain.FieldKnown {
		t.Errorf("role states: %v", role.FieldStates)
	}
	inst := byKey["aws:"+acct+":eu-central-1:aws.ec2.instance:i-1"]
	if inst.Attributes["links"].(map[string]any)["instance_profile"] != "aws:"+acct+":global:aws.iam.instance_profile:web-profile" {
		t.Errorf("instance profile link: %v", inst.Attributes["links"])
	}
	for _, e := range cov {
		if e.Status != domain.CoverageComplete {
			t.Errorf("coverage %s/%s = %s", e.Collector, e.Region, e.Status)
		}
	}
	if covFor(cov, "aws.ec2", "eu-central-1").Pages < 2 {
		t.Error("pages must be counted")
	}
}

func TestAccessDeniedIsPartialNeverAbsent(t *testing.T) {
	f := newFakes()
	f.s3.deny["pab:data"] = true
	f.rds.deny = true
	f.iam.denyInline = true
	recs, cov, err := collect(t, f)
	if err != nil {
		t.Fatal(err)
	}
	if e := covFor(cov, "aws.s3", "eu-central-1"); e.Status != domain.CoveragePartial || e.ErrorCode != "AccessDenied" {
		t.Errorf("s3 coverage: %+v", e)
	}
	if e := covFor(cov, "aws.rds", "eu-central-1"); e.Status != domain.CoverageDenied {
		t.Errorf("rds coverage: %+v", e)
	}
	if e := covFor(cov, "aws.iam", "global"); e.Status != domain.CoveragePartial {
		t.Errorf("iam coverage: %+v", e)
	}
	n := normalize.New()
	for _, r := range recs {
		res, _, _ := n.Normalize(r)
		if r.Type == "aws.s3.bucket" && res.FieldStates["public_access_block.block_public_acls"] != domain.FieldError {
			t.Errorf("denied field must be ERROR, got %s", res.FieldStates["public_access_block.block_public_acls"])
		}
		if r.Type == "aws.iam.role" && res.FieldStates["inline_policies"] != domain.FieldError {
			t.Errorf("denied inline policies must be ERROR, got %s", res.FieldStates["inline_policies"])
		}
	}
}

func TestRepeatedPaginationTokenStops(t *testing.T) {
	f := newFakes()
	f.ec2.loopTokens = true
	done := make(chan struct{})
	go func() { _, _, _ = collect(t, f); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("collector looped on a repeated pagination token")
	}
	if f.ec2.calls["instances"] > 3 {
		t.Fatalf("repeated token must stop pagination quickly, calls=%d", f.ec2.calls["instances"])
	}
}

func TestScopeValidation(t *testing.T) {
	bad := []Scope{
		{AccountID: "12", Regions: []string{"eu-central-1"}},
		{AccountID: acct},
		{AccountID: acct, Regions: []string{"moon-1"}},
		{AccountID: acct, Regions: []string{"eu-central-1"}, Services: []string{"aws.athena"}},
	}
	for _, s := range bad {
		if s.Validate() == nil {
			t.Errorf("scope must be rejected: %+v", s)
		}
	}
	if err := scope.Validate(); err != nil {
		t.Fatal(err)
	}
}

// ListBuckets may omit BucketRegion (older API behaviour, emulators): the region
// is then asked with GetBucketLocation; if that fails the bucket is not read and
// the coverage is PARTIAL, never COMPLETE.
func TestBucketWithoutReportedRegion(t *testing.T) {
	f := newFakes()
	f.s3.buckets = []s3types.Bucket{{Name: aws.String("located")}, {Name: aws.String("legacy-eu")}, {Name: aws.String("hidden")}}
	f.s3.locations = map[string]string{"located": "eu-central-1", "legacy-eu": "EU"}
	f.s3.deny["location:hidden"] = true
	recs, cov, err := collect(t, f)
	if err != nil {
		t.Fatal(err)
	}
	read := map[string]bool{}
	for _, r := range recs {
		if r.Type == "aws.s3.bucket" {
			read[r.NativeID] = true
		}
	}
	if !read["located"] || read["legacy-eu"] || read["hidden"] {
		t.Errorf("buckets read: %v (want only the one located in eu-central-1)", read)
	}
	for _, e := range cov {
		if e.Collector == "aws.s3" && (e.Status != domain.CoveragePartial || e.ErrorCode != "AccessDenied") {
			t.Errorf("a bucket of unknown region must make S3 coverage PARTIAL: %+v", e)
		}
	}
	if bucketRegion("") != "us-east-1" || bucketRegion("EU") != "eu-west-1" || bucketRegion("eu-central-1") != "eu-central-1" {
		t.Error("location constraint mapping")
	}
}

// A bucket without an encryption configuration is recorded with the documented
// SSE-S3 default as derived data, not as an error and not as "unencrypted".
func TestBucketWithoutEncryptionConfigurationUsesTheDocumentedDefault(t *testing.T) {
	f := newFakes()
	f.s3.deny["noenc:data"] = true
	recs, cov, err := collect(t, f)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range recs {
		if r.Type == "aws.s3.bucket" && r.NativeID == "data" {
			enc, _ := r.Data["encryption"].(map[string]any)
			if enc["sse_algorithm"] != "AES256" || enc["source"] != "aws_default" || len(r.Derived) != 2 {
				t.Errorf("default encryption: %v derived=%v", enc, r.Derived)
			}
		}
	}
	if e := covFor(cov, "aws.s3", "eu-central-1"); e.Status != "" && e.Status != domain.CoverageComplete {
		t.Errorf("a missing encryption configuration is not a collection failure: %+v", e)
	}
}
