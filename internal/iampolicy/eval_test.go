package iampolicy

// Unit tests of the evaluator on policy text. Each case follows a rule stated in
// the IAM User Guide ("Policy evaluation logic", "Cross-account policy evaluation
// logic", "Permissions boundaries", "IAM JSON policy elements: Condition
// operators", "Policy variables"); the policies are written for these tests, in
// the shape of the guide's examples. No AWS call is made: agreement with AWS's
// own engine (Policy Simulator) needs an account and is not claimed.

import (
	"reflect"
	"testing"
)

const (
	acct    = "111122223333"
	other   = "444455556666"
	roleARN = "arn:aws:iam::111122223333:role/app"
	sessARN = "arn:aws:sts::111122223333:assumed-role/app/s1"
	bucket  = "arn:aws:s3:::data/report.csv"
)

func stmts(t *testing.T, js string) []Statement {
	t.Helper()
	d, err := Parse(js)
	if err != nil {
		t.Fatal(err)
	}
	return Statements(d)
}

func roleReq(action, resource string, ctx *Context) Request {
	if ctx == nil {
		ctx = NewContext()
	}
	return Request{Action: action, Resource: resource, SameAccount: True, Context: ctx,
		Principal: Principal{Type: "role", ARN: roleARN, SessionARN: sessARN, Account: acct}}
}

const allowS3 = `{"Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"*"}]}`

func TestIdentityAllowAndExplicitDeny(t *testing.T) {
	p := Policies{Identity: stmts(t, allowS3), ResourceKnown: true}
	if d := Evaluate(roleReq("s3:GetObject", bucket, nil), p); d.Effect != "ALLOW" {
		t.Fatalf("allow: %+v", d)
	}
	p.Identity = append(p.Identity, stmts(t, `{"Statement":{"Sid":"NoData","Effect":"Deny","Action":"s3:GetObject","Resource":"arn:aws:s3:::data/*"}}`)...)
	d := Evaluate(roleReq("s3:GetObject", bucket, nil), p)
	if d.Effect != "DENY" || d.Reason != ReasonExplicitDeny || !reflect.DeepEqual(d.Statements, []string{"identity:NoData"}) {
		t.Fatalf("explicit deny must win: %+v", d)
	}
	if d := Evaluate(roleReq("ec2:RunInstances", "*", nil), Policies{Identity: stmts(t, allowS3), ResourceKnown: true}); d.Reason != ReasonImplicitDeny {
		t.Fatalf("no allow: implicit deny, got %+v", d)
	}
}

func TestNotActionAndNotResource(t *testing.T) {
	p := Policies{ResourceKnown: true, Identity: stmts(t, `{"Statement":[
		{"Effect":"Allow","NotAction":"iam:*","Resource":"*"},
		{"Effect":"Deny","Action":"s3:*","NotResource":["arn:aws:s3:::data","arn:aws:s3:::data/*"]}]}`)}
	cases := map[string]string{
		"s3:GetObject|" + bucket:            "ALLOW",
		"iam:CreateUser|*":                  "DENY",
		"s3:GetObject|arn:aws:s3:::other/x": "DENY",
		"ec2:DescribeInstances|*":           "ALLOW",
	}
	for k, want := range cases {
		a, r, _ := cut(k)
		if d := Evaluate(roleReq(a, r, nil), p); d.Effect != want {
			t.Errorf("%s: %s, want %s", k, d.Effect, want)
		}
	}
}

func cut(s string) (string, string, bool) {
	for i := range s {
		if s[i] == '|' {
			return s[:i], s[i+1:], true
		}
	}
	return s, "", false
}

func TestConditionsOnUnknownContextAreUnknown(t *testing.T) {
	p := Policies{ResourceKnown: true, Identity: stmts(t, `{"Statement":{"Effect":"Allow","Action":"s3:GetObject","Resource":"*",
		"Condition":{"IpAddress":{"aws:SourceIp":"203.0.113.0/24"}}}}`)}
	d := Evaluate(roleReq("s3:GetObject", bucket, nil), p)
	if d.Effect != "UNKNOWN" || d.Reason != ReasonConditionUnknown || !reflect.DeepEqual(d.UnknownKeys, []string{"aws:SourceIp"}) {
		t.Fatalf("source IP is runtime context: %+v", d)
	}
	ctx := NewContext().Set("aws:SourceIp", "203.0.113.7")
	if d := Evaluate(roleReq("s3:GetObject", bucket, ctx), p); d.Effect != "ALLOW" {
		t.Fatalf("known IP inside the range: %+v", d)
	}
	ctx = NewContext().Set("aws:SourceIp", "198.51.100.1")
	if d := Evaluate(roleReq("s3:GetObject", bucket, ctx), p); d.Effect != "DENY" {
		t.Fatalf("known IP outside the range: %+v", d)
	}
}

func TestDenyWithUnknownConditionMakesAllowUnknown(t *testing.T) {
	// The guide's "deny when MFA is not present" pattern.
	p := Policies{ResourceKnown: true, Identity: append(stmts(t, allowS3), stmts(t, `{"Statement":{"Sid":"NoMFA","Effect":"Deny","Action":"*","Resource":"*",
		"Condition":{"BoolIfExists":{"aws:MultiFactorAuthPresent":"false"}}}}`)...)}
	d := Evaluate(roleReq("s3:GetObject", bucket, nil), p)
	if d.Effect != "UNKNOWN" || d.Reason != ReasonDenyMayApply {
		t.Fatalf("unknown MFA: %+v", d)
	}
	// IfExists: a key known to be absent makes the condition true, so the deny applies.
	if d := Evaluate(roleReq("s3:GetObject", bucket, NewContext().SetAbsent("aws:MultiFactorAuthPresent")), p); d.Reason != ReasonExplicitDeny {
		t.Fatalf("absent key with IfExists: %+v", d)
	}
	if d := Evaluate(roleReq("s3:GetObject", bucket, NewContext().Set("aws:MultiFactorAuthPresent", "true")), p); d.Effect != "ALLOW" {
		t.Fatalf("MFA present: %+v", d)
	}
}

func TestAbsentKeysByOperator(t *testing.T) {
	ctx := NewContext().SetAbsent("aws:PrincipalTag/team", "aws:TagKeys", "aws:TokenIssueTime")
	cases := []struct {
		cond string
		want Tri
	}{
		{`{"StringEquals":{"aws:PrincipalTag/team":"data"}}`, False},
		{`{"StringNotEquals":{"aws:PrincipalTag/team":"data"}}`, True}, // negated operator, key absent
		{`{"StringEqualsIfExists":{"aws:PrincipalTag/team":"data"}}`, True},
		{`{"ForAllValues:StringEquals":{"aws:TagKeys":["a","b"]}}`, True}, // empty set
		{`{"ForAnyValue:StringEquals":{"aws:TagKeys":["a","b"]}}`, False}, // empty set
		{`{"Null":{"aws:TokenIssueTime":"true"}}`, True},
		{`{"Null":{"aws:TokenIssueTime":"false"}}`, False},
	}
	for _, c := range cases {
		e := &evaluator{req: roleReq("s3:GetObject", bucket, ctx), unknowns: map[string]bool{}}
		s := stmts(t, `{"Statement":{"Effect":"Allow","Action":"*","Resource":"*","Condition":`+c.cond+`}}`)[0]
		if got := e.conditions(s.Conditions); got != c.want {
			t.Errorf("%s: %v, want %v", c.cond, got, c.want)
		}
	}
}

func TestSetOperatorsAndKnownTags(t *testing.T) {
	ctx := NewContext().Set("aws:TagKeys", "owner", "env").Set("aws:PrincipalTag/team", "data")
	cases := []struct {
		cond string
		want Tri
	}{
		{`{"ForAllValues:StringEquals":{"aws:TagKeys":["owner","env","cost"]}}`, True},
		{`{"ForAllValues:StringEquals":{"aws:TagKeys":["owner"]}}`, False},
		{`{"ForAnyValue:StringEquals":{"aws:TagKeys":["env"]}}`, True},
		{`{"ForAnyValue:StringLike":{"aws:TagKeys":["x*"]}}`, False},
		{`{"StringLike":{"aws:PrincipalTag/team":"da*"}}`, True},
		{`{"StringEqualsIgnoreCase":{"aws:PrincipalTag/team":"DATA"}}`, True},
		{`{"StringEquals":{"aws:PrincipalTag/team":"DATA"}}`, False},
		{`{"StringEquals":{"aws:PrincipalTag/team":"data"},"IpAddress":{"aws:SourceIp":"10.0.0.0/8"}}`, Unknown},
		{`{"StringEquals":{"aws:PrincipalTag/team":"web"},"IpAddress":{"aws:SourceIp":"10.0.0.0/8"}}`, False}, // AND: one false decides
	}
	for _, c := range cases {
		e := &evaluator{req: roleReq("s3:GetObject", bucket, ctx), unknowns: map[string]bool{}}
		s := stmts(t, `{"Statement":{"Effect":"Allow","Action":"*","Resource":"*","Condition":`+c.cond+`}}`)[0]
		if got := e.conditions(s.Conditions); got != c.want {
			t.Errorf("%s: %v, want %v", c.cond, got, c.want)
		}
	}
}

func TestNumericDateArnAndBool(t *testing.T) {
	ctx := NewContext().Set("s3:max-keys", "10").Set("aws:CurrentTime", "2026-06-01T00:00:00Z").
		Set("aws:SourceArn", "arn:aws:sns:eu-west-1:111122223333:topic-a").Set("aws:SecureTransport", "false")
	cases := []struct {
		cond string
		want Tri
	}{
		{`{"NumericLessThanEquals":{"s3:max-keys":"10"}}`, True},
		{`{"NumericGreaterThan":{"s3:max-keys":10}}`, False},
		{`{"DateLessThan":{"aws:CurrentTime":"2027-01-01T00:00:00Z"}}`, True},
		{`{"DateGreaterThan":{"aws:CurrentTime":"2027-01-01"}}`, False},
		{`{"ArnLike":{"aws:SourceArn":"arn:aws:sns:*:111122223333:topic-*"}}`, True},
		{`{"ArnLike":{"aws:SourceArn":"arn:aws:sns:*:*:topic"}}`, False},
		{`{"ArnNotEquals":{"aws:SourceArn":"arn:aws:sns:eu-west-1:111122223333:topic-b"}}`, True},
		{`{"Bool":{"aws:SecureTransport":false}}`, True},
		{`{"Bool":{"aws:SecureTransport":"true"}}`, False},
		{`{"NotIpAddress":{"aws:SourceIp":"10.0.0.0/8"}}`, Unknown},
		{`{"SomeNewOperator":{"aws:SecureTransport":"true"}}`, Unknown},
	}
	for _, c := range cases {
		e := &evaluator{req: roleReq("s3:GetObject", bucket, ctx), unknowns: map[string]bool{}}
		s := stmts(t, `{"Statement":{"Effect":"Allow","Action":"*","Resource":"*","Condition":`+c.cond+`}}`)[0]
		if got := e.conditions(s.Conditions); got != c.want {
			t.Errorf("%s: %v, want %v", c.cond, got, c.want)
		}
	}
}

func TestPolicyVariables(t *testing.T) {
	home := `{"Statement":{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::home/${aws:username}/*"}}`
	// A role session has no aws:username: the element does not match.
	p := Policies{ResourceKnown: true, Identity: stmts(t, home)}
	if d := Evaluate(roleReq("s3:GetObject", "arn:aws:s3:::home/ana/f", NewContext().SetAbsent("aws:username")), p); d.Effect != "DENY" {
		t.Fatalf("role without username: %+v", d)
	}
	user := Request{Action: "s3:GetObject", Resource: "arn:aws:s3:::home/ana/f", SameAccount: True, Context: NewContext().Set("aws:username", "ana"),
		Principal: Principal{Type: "user", ARN: "arn:aws:iam::111122223333:user/ana", Account: acct}}
	if d := Evaluate(user, p); d.Effect != "ALLOW" {
		t.Fatalf("user ana: %+v", d)
	}
	user.Resource = "arn:aws:s3:::home/bob/f"
	if d := Evaluate(user, p); d.Effect != "DENY" {
		t.Fatalf("other home: %+v", d)
	}
	if d := Evaluate(roleReq("s3:GetObject", "arn:aws:s3:::home/ana/f", nil), p); d.Effect != "UNKNOWN" {
		t.Fatalf("unknown username: %+v", d)
	}
	def := Policies{ResourceKnown: true, Identity: stmts(t, `{"Statement":{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::home/${aws:username, 'shared'}/*"}}`)}
	if d := Evaluate(roleReq("s3:GetObject", "arn:aws:s3:::home/shared/f", NewContext().SetAbsent("aws:username")), def); d.Effect != "ALLOW" {
		t.Fatalf("default value: %+v", d)
	}
}

func TestPermissionsBoundary(t *testing.T) {
	boundary := stmts(t, `{"Statement":{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::data/*"}}`)
	p := Policies{ResourceKnown: true, Identity: stmts(t, allowS3), Boundary: boundary, HasBoundary: true, BoundaryKnown: true}
	if d := Evaluate(roleReq("s3:GetObject", bucket, nil), p); d.Effect != "ALLOW" {
		t.Fatalf("inside the boundary: %+v", d)
	}
	if d := Evaluate(roleReq("s3:GetObject", "arn:aws:s3:::logs/x", nil), p); d.Reason != ReasonImplicitDeny {
		t.Fatalf("outside the boundary: %+v", d)
	}
	if d := Evaluate(roleReq("s3:PutObject", bucket, nil), p); d.Reason != ReasonImplicitDeny {
		t.Fatalf("action outside the boundary: %+v", d)
	}
	// The boundary alone grants nothing.
	if d := Evaluate(roleReq("s3:GetObject", bucket, nil), Policies{ResourceKnown: true, Boundary: boundary, HasBoundary: true, BoundaryKnown: true}); d.Effect != "DENY" {
		t.Fatalf("boundary without identity policy: %+v", d)
	}
	p.BoundaryKnown, p.Boundary = false, nil
	if d := Evaluate(roleReq("s3:GetObject", bucket, nil), p); d.Effect != "UNKNOWN" || d.Reason != ReasonBoundaryUnknown {
		t.Fatalf("boundary not read: %+v", d)
	}
}

func TestResourcePolicySameAccount(t *testing.T) {
	byRole := stmts(t, `{"Statement":{"Effect":"Allow","Principal":{"AWS":"`+roleARN+`"},"Action":"s3:GetObject","Resource":"arn:aws:s3:::data/*"}}`)
	bySession := stmts(t, `{"Statement":{"Effect":"Allow","Principal":{"AWS":"`+sessARN+`"},"Action":"s3:GetObject","Resource":"arn:aws:s3:::data/*"}}`)
	byAccount := stmts(t, `{"Statement":{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::111122223333:root"},"Action":"s3:GetObject","Resource":"arn:aws:s3:::data/*"}}`)
	tight := stmts(t, `{"Statement":{"Effect":"Allow","Action":"ec2:*","Resource":"*"}}`)
	req := roleReq("s3:GetObject", bucket, nil)
	if d := Evaluate(req, Policies{ResourceKnown: true, Resource: byRole}); d.Effect != "ALLOW" {
		t.Fatalf("bucket policy naming the role, no identity policy: %+v", d)
	}
	if d := Evaluate(req, Policies{ResourceKnown: true, Resource: byRole, HasBoundary: true, BoundaryKnown: true, Boundary: tight}); d.Effect != "DENY" {
		t.Fatalf("grant to the role ARN is limited by the boundary: %+v", d)
	}
	if d := Evaluate(req, Policies{ResourceKnown: true, Resource: bySession, HasBoundary: true, BoundaryKnown: true, Boundary: tight}); d.Effect != "ALLOW" {
		t.Fatalf("grant to the session ARN is not limited by the boundary: %+v", d)
	}
	if d := Evaluate(req, Policies{ResourceKnown: true, Resource: byAccount}); d.Effect != "DENY" {
		t.Fatalf("grant to the account delegates to identity policies: %+v", d)
	}
	deny := stmts(t, `{"Statement":{"Sid":"OnlyTLS","Effect":"Deny","Principal":"*","Action":"s3:*","Resource":"arn:aws:s3:::data/*","Condition":{"Bool":{"aws:SecureTransport":"false"}}}}`)
	d := Evaluate(req, Policies{ResourceKnown: true, Identity: stmts(t, allowS3), Resource: deny})
	if d.Effect != "UNKNOWN" || d.Reason != ReasonDenyMayApply || !reflect.DeepEqual(d.UnknownKeys, []string{"aws:SecureTransport"}) {
		t.Fatalf("TLS-only bucket policy depends on the request: %+v", d)
	}
	// Same account, resource policy not read: it could only add denies.
	d = Evaluate(req, Policies{ResourceKnown: false, Identity: stmts(t, allowS3)})
	if d.Effect != "ALLOW" || !contains(d.Unevaluated, "resource-based policy not read") {
		t.Fatalf("same-account allow with an unread resource policy: %+v", d)
	}
}

func TestCrossAccountNeedsBothSides(t *testing.T) {
	req := roleReq("s3:GetObject", bucket, nil)
	req.SameAccount = False
	req.Principal.Account = other
	req.Principal.ARN = "arn:aws:iam::444455556666:role/app"
	byAccount := stmts(t, `{"Statement":{"Effect":"Allow","Principal":{"AWS":"444455556666"},"Action":"s3:GetObject","Resource":"arn:aws:s3:::data/*"}}`)
	if d := Evaluate(req, Policies{ResourceKnown: true, Identity: stmts(t, allowS3)}); d.Effect != "DENY" {
		t.Fatalf("identity only: %+v", d)
	}
	if d := Evaluate(req, Policies{ResourceKnown: true, Resource: byAccount}); d.Effect != "DENY" {
		t.Fatalf("resource policy only: %+v", d)
	}
	if d := Evaluate(req, Policies{ResourceKnown: true, Identity: stmts(t, allowS3), Resource: byAccount}); d.Effect != "ALLOW" {
		t.Fatalf("both sides: %+v", d)
	}
	if d := Evaluate(req, Policies{ResourceKnown: false, Identity: stmts(t, allowS3)}); d.Effect != "UNKNOWN" || d.Reason != ReasonResourcePolicyUnkn {
		t.Fatalf("resource policy not read: %+v", d)
	}
	req.SameAccount = Unknown
	if d := Evaluate(req, Policies{ResourceKnown: true, Identity: stmts(t, allowS3)}); d.Effect != "UNKNOWN" || d.Reason != ReasonAccountRelationUnkn {
		t.Fatalf("account relation unknown: %+v", d)
	}
}

func TestOrganizationPolicies(t *testing.T) {
	full := stmts(t, `{"Statement":{"Effect":"Allow","Action":"*","Resource":"*"}}`)
	ec2Only := stmts(t, `{"Statement":{"Effect":"Allow","Action":"ec2:*","Resource":"*"}}`)
	p := Policies{ResourceKnown: true, Identity: stmts(t, allowS3), SCPs: [][]Statement{full, ec2Only}}
	if d := Evaluate(roleReq("s3:GetObject", bucket, nil), p); d.Reason != ReasonImplicitDeny {
		t.Fatalf("an SCP level without an allow denies: %+v", d)
	}
	p.SCPs = [][]Statement{full, append(append([]Statement{}, full...), stmts(t, `{"Statement":{"Effect":"Deny","Action":"s3:GetObject","Resource":"*"}}`)...)}
	if d := Evaluate(roleReq("s3:GetObject", bucket, nil), p); d.Reason != ReasonExplicitDeny {
		t.Fatalf("SCP deny: %+v", d)
	}
	p.SCPs = [][]Statement{full}
	d := Evaluate(roleReq("s3:GetObject", bucket, nil), p)
	if d.Effect != "ALLOW" || contains(d.Unevaluated, "service control policies not supplied") {
		t.Fatalf("SCP allows: %+v", d)
	}
	// An SCP never grants on its own.
	if d := Evaluate(roleReq("s3:GetObject", bucket, nil), Policies{ResourceKnown: true, SCPs: [][]Statement{full}}); d.Effect != "DENY" {
		t.Fatalf("SCP alone: %+v", d)
	}
	rcp := stmts(t, `{"Statement":{"Effect":"Deny","Principal":"*","Action":"s3:*","Resource":"*","Condition":{"StringNotEqualsIfExists":{"aws:PrincipalAccount":"111122223333"}}}}`)
	rcpFull := stmts(t, `{"Statement":{"Effect":"Allow","Principal":"*","Action":"*","Resource":"*"}}`) // RCPFullAWSAccess
	ctx := NewContext().Set("aws:PrincipalAccount", acct)
	if d := Evaluate(roleReq("s3:GetObject", bucket, ctx), Policies{ResourceKnown: true, Identity: stmts(t, allowS3), RCPs: [][]Statement{append(append([]Statement{}, rcpFull...), rcp...)}}); d.Effect != "ALLOW" {
		t.Fatalf("RCP limited to outside principals: %+v", d)
	}
	ctx = NewContext().Set("aws:PrincipalAccount", other)
	if d := Evaluate(roleReq("s3:GetObject", bucket, ctx), Policies{ResourceKnown: true, Identity: stmts(t, allowS3), RCPs: [][]Statement{append(append([]Statement{}, rcpFull...), rcp...)}}); d.Reason != ReasonExplicitDeny {
		t.Fatalf("RCP denies outside principals: %+v", d)
	}
}

func TestTrustPolicies(t *testing.T) {
	trust := stmts(t, `{"Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"},
		{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::111122223333:role/ci"},"Action":"sts:AssumeRole","Condition":{"StringEquals":{"sts:ExternalId":"x"}}}]}`)
	target := "arn:aws:iam::111122223333:role/deploy"
	svc := Request{Action: "sts:AssumeRole", Resource: target, Context: NewContext(), Principal: Principal{Type: "service", Service: "ec2.amazonaws.com"}}
	if d := Evaluate(svc, Policies{ResourceKnown: true, Resource: trust}); d.Effect != "ALLOW" {
		t.Fatalf("service principal: %+v", d)
	}
	svc.Principal.Service = "lambda.amazonaws.com"
	if d := Evaluate(svc, Policies{ResourceKnown: true, Resource: trust}); d.Effect != "DENY" {
		t.Fatalf("other service: %+v", d)
	}
	ci := Request{Action: "sts:AssumeRole", Resource: target, SameAccount: True, Context: NewContext(),
		Principal: Principal{Type: "role", ARN: "arn:aws:iam::111122223333:role/ci", Account: acct}}
	if d := Evaluate(ci, Policies{ResourceKnown: true, Resource: trust}); d.Effect != "UNKNOWN" || !reflect.DeepEqual(d.UnknownKeys, []string{"sts:ExternalId"}) {
		t.Fatalf("external ID is request context: %+v", d)
	}
	ci.Principal.ARN = "arn:aws:iam::111122223333:role/web"
	if d := Evaluate(ci, Policies{ResourceKnown: true, Resource: trust}); d.Effect != "DENY" {
		t.Fatalf("role not named: %+v", d)
	}
}

func TestNotPrincipalDeny(t *testing.T) {
	res := stmts(t, `{"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::data/*"},
		{"Effect":"Deny","NotPrincipal":{"AWS":["`+roleARN+`"]},"Action":"s3:*","Resource":"arn:aws:s3:::data/*"}]}`)
	if d := Evaluate(roleReq("s3:GetObject", bucket, nil), Policies{ResourceKnown: true, Resource: res}); d.Effect != "ALLOW" {
		t.Fatalf("named principal is exempt: %+v", d)
	}
	req := roleReq("s3:GetObject", bucket, nil)
	req.Principal.ARN = "arn:aws:iam::111122223333:role/web"
	if d := Evaluate(req, Policies{ResourceKnown: true, Resource: res}); d.Reason != ReasonExplicitDeny {
		t.Fatalf("everyone else is denied: %+v", d)
	}
}

func TestPublicPolicy(t *testing.T) {
	cases := []struct {
		doc               string
		public, determine bool
	}{
		{`{"Statement":{"Effect":"Allow","Principal":"*","Action":"sqs:SendMessage","Resource":"*"}}`, true, true},
		{`{"Statement":{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sqs:SendMessage","Resource":"*","Condition":{"ArnEquals":{"aws:SourceArn":"arn:aws:sns:eu-west-1:111122223333:t"}}}}`, false, true},
		{`{"Statement":{"Effect":"Allow","Principal":"*","Action":"kms:Decrypt","Resource":"*","Condition":{"StringEquals":{"kms:CallerAccount":"111122223333"}}}}`, false, true},
		{`{"Statement":{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"*","Condition":{"IpAddress":{"aws:SourceIp":"0.0.0.0/0"}}}}`, true, true},
		{`{"Statement":{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"*","Condition":{"IpAddress":{"aws:SourceIp":"203.0.113.0/24"}}}}`, false, true},
		{`{"Statement":{"Effect":"Allow","Principal":"*","Action":"lambda:InvokeFunctionUrl","Resource":"*","Condition":{"StringEquals":{"lambda:FunctionUrlAuthType":"NONE"}}}}`, true, true},
		{`{"Statement":{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"*","Condition":{"StringEquals":{"aws:SourceAccount":"*"}}}}`, true, true},
		{`{"Statement":{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"*","Condition":{"StringEquals":{"aws:Referer":"x"}}}}`, false, false},
		{`{"Statement":{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::111122223333:root"},"Action":"*","Resource":"*"}}`, false, true},
		{`{"Statement":{"Effect":"Allow","Principal":{"Service":"sns.amazonaws.com"},"Action":"sqs:SendMessage","Resource":"*"}}`, false, true},
	}
	for _, c := range cases {
		d, _ := Parse(c.doc)
		p, ok := PublicPolicy(d)
		if p != c.public || ok != c.determine {
			t.Errorf("%s: public=%v determinable=%v", c.doc, p, ok)
		}
	}
}

func TestPublicPolicyVacuousConditions(t *testing.T) {
	for _, c := range []string{
		`{"ForAllValues:StringEquals":{"aws:username":"pull-user-1"}}`,  // true when the key is absent
		`{"StringEqualsIfExists":{"aws:SourceAccount":"111122223333"}}`, // idem
	} {
		d, _ := Parse(`{"Statement":{"Effect":"Allow","Principal":"*","Action":"ecr:BatchGetImage","Condition":` + c + `}}`)
		if p, ok := PublicPolicy(d); !p || !ok {
			t.Errorf("%s: public=%v determinable=%v", c, p, ok)
		}
	}
}
