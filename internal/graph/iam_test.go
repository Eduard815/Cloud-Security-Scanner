package graph

// Unit tests of the IAM-derived relations on hand-built resources (no cloud,
// no database): each case checks one evaluator layer as the graph applies it.

import (
	"testing"
	"time"

	"cloud-security-scanner/internal/domain"
	"cloud-security-scanner/internal/iampolicy"
)

const testAcct = "111122223333"

func awsRole(name string, policy string, extra map[string]any, states ...string) domain.Resource {
	attrs := map[string]any{"arn": "arn:aws:iam::" + testAcct + ":role/" + name}
	fs := known(append([]string{"arn"}, states...)...)
	if policy != "" {
		attrs["inline_policies"] = []any{map[string]any{"name": "p", "document": mustDoc(policy)}}
		fs["inline_policies"] = domain.FieldKnown
	}
	for k, v := range extra {
		attrs[k] = v
		fs[k] = domain.FieldKnown
	}
	return domain.Resource{Key: "role:" + name, Provider: "aws", ScopeID: testAcct, Type: "aws.iam.role", Attributes: attrs, FieldStates: fs}
}

func awsBucket(name, policy string, account string) domain.Resource {
	attrs := map[string]any{"name": name}
	fs := known("name")
	if policy != "" {
		attrs["policy"] = mustDoc(policy)
		fs["policy"] = domain.FieldKnown
	}
	return domain.Resource{Key: "s3:" + name, Provider: "aws", ScopeID: account, Type: "aws.s3.bucket", Attributes: attrs, FieldStates: fs}
}

func mustDoc(s string) map[string]any {
	d, err := iampolicy.Parse(s)
	if err != nil {
		panic(err)
	}
	return d
}

func state(t *testing.T, g *Graph, from, to, kind string) string {
	t.Helper()
	if r, ok := find(g, from, to, kind); ok {
		return string(r.State)
	}
	return "none"
}

const readAll = `{"Statement":{"Effect":"Allow","Action":"s3:*","Resource":"*"}}`

func TestGrantLayers(t *testing.T) {
	roleARN := "arn:aws:iam::" + testAcct + ":role/app"
	cases := []struct {
		name   string
		role   domain.Resource
		bucket domain.Resource
		extra  []domain.Resource
		opts   Options
		want   string
	}{
		{"identity only, no bucket policy read", awsRole("app", readAll, nil), awsBucket("data", "", testAcct), nil, Options{}, "INFERRED"},
		{"explicit deny in the bucket policy", awsRole("app", readAll, nil),
			awsBucket("data", `{"Statement":{"Effect":"Deny","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::data/*"}}`, testAcct), nil, Options{}, "none"},
		{"bucket policy names the role, no identity policy", awsRole("app", "", nil),
			awsBucket("data", `{"Statement":{"Effect":"Allow","Principal":{"AWS":"`+roleARN+`"},"Action":"s3:GetObject","Resource":"arn:aws:s3:::data/*"}}`, testAcct), nil, Options{}, "INFERRED"},
		{"TLS-only bucket policy depends on the request", awsRole("app", readAll, nil),
			awsBucket("data", `{"Statement":{"Effect":"Deny","Principal":"*","Action":"s3:*","Resource":"arn:aws:s3:::data/*","Condition":{"Bool":{"aws:SecureTransport":"false"}}}}`, testAcct), nil, Options{}, "UNKNOWN"},
		{"boundary excludes the bucket", awsRole("app", readAll, map[string]any{"permissions_boundary_arn": "arn:aws:iam::" + testAcct + ":policy/b"}),
			awsBucket("data", "", testAcct),
			[]domain.Resource{{Key: "pol:b", Type: "aws.iam.policy", FieldStates: known("arn", "document"), Attributes: map[string]any{"arn": "arn:aws:iam::" + testAcct + ":policy/b",
				"document": mustDoc(`{"Statement":{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::logs/*"}}`)}}}, Options{}, "none"},
		{"boundary attached but not read", awsRole("app", readAll, map[string]any{"permissions_boundary_arn": "arn:aws:iam::" + testAcct + ":policy/unread"}),
			awsBucket("data", "", testAcct), nil, Options{}, "UNKNOWN"},
		{"bucket in another account, identity only", awsRole("app", readAll, nil), awsBucket("data", `{}`, "444455556666"), nil, Options{}, "none"},
		{"SCP denies S3", awsRole("app", readAll, nil), awsBucket("data", "", testAcct), nil,
			Options{SCPs: [][]iampolicy.Statement{iampolicy.Statements(mustDoc(`{"Statement":{"Effect":"Allow","Action":"ec2:*","Resource":"*"}}`))}}, "none"},
		{"grant limited to a prefix", awsRole("app", `{"Statement":{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::data/reports/*"}}`, nil),
			awsBucket("data", "", testAcct), nil, Options{}, "INFERRED"},
		{"deny on the prefix the only grant names", awsRole("app", `{"Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::data/reports/*"},
			{"Effect":"Deny","Action":"s3:GetObject","Resource":"arn:aws:s3:::data/*"}]}`, nil), awsBucket("data", "", testAcct), nil, Options{}, "none"},
		{"condition on the principal's own tag", awsRole("app", `{"Statement":{"Effect":"Allow","Action":"s3:GetObject","Resource":"*","Condition":{"StringEquals":{"aws:PrincipalTag/team":"data"}}}}`, nil, "tags"),
			awsBucket("data", "", testAcct), nil, Options{}, "none"},
	}
	for _, c := range cases {
		res := append([]domain.Resource{c.role, c.bucket}, c.extra...)
		g := BuildWith("s", res, nil, time.Unix(0, 0), c.opts)
		if got := state(t, g, c.role.Key, c.bucket.Key, RelPolicyGrants); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
	tagged := awsRole("app", `{"Statement":{"Effect":"Allow","Action":"s3:GetObject","Resource":"*","Condition":{"StringEquals":{"aws:PrincipalTag/team":"data"}}}}`, nil, "tags")
	tagged.Tags = map[string]string{"team": "data"}
	g := Build("s", []domain.Resource{tagged, awsBucket("data", "", testAcct)}, nil, time.Unix(0, 0))
	if got := state(t, g, "role:app", "s3:data", RelPolicyGrants); got != "INFERRED" {
		t.Errorf("tag condition met: %s", got)
	}
}

func TestRDSResourceIDNotCollected(t *testing.T) {
	db := domain.Resource{Key: "rds:orders", Provider: "aws", ScopeID: testAcct, Region: "eu-west-1", Type: "aws.rds.instance",
		FieldStates: known("identifier", "arn"), Attributes: map[string]any{"identifier": "orders", "arn": "arn:aws:rds:eu-west-1:" + testAcct + ":db:orders"}}
	specific := awsRole("app", `{"Statement":{"Effect":"Allow","Action":"rds-db:connect","Resource":"arn:aws:rds-db:eu-west-1:`+testAcct+`:dbuser:db-ABCDEF/app"}}`, nil)
	g := Build("s", []domain.Resource{specific, db}, nil, time.Unix(0, 0))
	if r, ok := find(g, "role:app", "rds:orders", RelPolicyGrants); !ok || r.State != domain.RelUnknown || r.EvidenceRef != "role:app#iam-eval:rds-db:connect:RESOURCE_ID_NOT_COLLECTED" {
		t.Fatalf("a DbiResourceId the scanner does not collect: %+v %v", r, ok)
	}
	any := awsRole("app", `{"Statement":{"Effect":"Allow","Action":"rds-db:connect","Resource":"arn:aws:rds-db:*:*:dbuser:*/*"}}`, nil)
	g = Build("s", []domain.Resource{any, db}, nil, time.Unix(0, 0))
	if got := state(t, g, "role:app", "rds:orders", RelPolicyGrants); got != "INFERRED" {
		t.Fatalf("wildcard rds-db grant: %s", got)
	}
}

func TestAssumeThroughAccountPrincipal(t *testing.T) {
	trustAccount := map[string]any{"trust_policy": mustDoc(`{"Statement":{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::` + testAcct + `:root"},"Action":"sts:AssumeRole"}}`)}
	target := awsRole("deploy", "", trustAccount)
	ci := awsRole("ci", `{"Statement":{"Effect":"Allow","Action":"sts:AssumeRole","Resource":"arn:aws:iam::`+testAcct+`:role/deploy"}}`, nil)
	web := awsRole("web", readAll, nil)
	g := Build("s", []domain.Resource{target, ci, web}, nil, time.Unix(0, 0))
	if got := state(t, g, "role:ci", "role:deploy", RelMayAssume); got != "INFERRED" {
		t.Errorf("account principal + identity allow: %s", got)
	}
	if got := state(t, g, "role:web", "role:deploy", RelMayAssume); got != "none" {
		t.Errorf("account principal without identity allow: %s", got)
	}
	// An explicit role ARN in the same account needs no identity policy.
	named := awsRole("deploy", "", map[string]any{"trust_policy": mustDoc(`{"Statement":{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::` + testAcct + `:role/web"},"Action":"sts:AssumeRole"}}`)})
	g = Build("s", []domain.Resource{named, web}, nil, time.Unix(0, 0))
	if got := state(t, g, "role:web", "role:deploy", RelMayAssume); got != "INFERRED" {
		t.Errorf("named role, same account: %s", got)
	}
	// Cross account: the trust policy alone is not enough.
	foreign := awsRole("web", readAll, nil)
	foreign.Key, foreign.ScopeID = "role:foreign", "444455556666"
	foreign.Attributes["arn"] = "arn:aws:iam::444455556666:role/web"
	cross := awsRole("deploy", "", map[string]any{"trust_policy": mustDoc(`{"Statement":{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::444455556666:role/web"},"Action":"sts:AssumeRole"}}`)})
	g = Build("s", []domain.Resource{cross, foreign}, nil, time.Unix(0, 0))
	if got := state(t, g, "role:foreign", "role:deploy", RelMayAssume); got != "none" {
		t.Errorf("cross-account without identity allow: %s", got)
	}
}
