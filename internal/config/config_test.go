package config

import (
	"strings"
	"testing"

	"cloud-security-scanner/internal/domain"
)

func TestDefaultBaseline(t *testing.T) {
	b, err := DefaultBaseline()
	if err != nil {
		t.Fatal(err)
	}
	if b.OwnerTagKey != "owner" || len(b.ApprovedIngressCIDRs) == 0 || b.MinBackupRetentionDays == nil {
		t.Fatalf("unexpected default baseline %+v", b)
	}
}

func TestBaselineIsStrict(t *testing.T) {
	cases := []string{
		`{"schema_version":"1","unknown_field":true}`,
		`{"schema_version":"2"}`,
		`{"schema_version":"1","default_visibility":"sometimes"}`,
		`{"schema_version":"1","deletion_protection":"maybe"}`,
	}
	for _, c := range cases {
		if _, err := ReadBaseline(strings.NewReader(c)); err == nil {
			t.Errorf("must be rejected: %s", c)
		}
	}
}

func TestDeclarations(t *testing.T) {
	b, _ := DefaultBaseline()
	r := domain.Resource{Key: "k", Tags: map[string]string{domain.TagVisibility: "private", domain.TagCriticality: "critical", domain.TagClassification: "sensitive"}}
	d := b.Declare(r)
	if !d.Private || !d.Critical || !d.Sensitive || d.Criticality != "critical" {
		t.Fatalf("%+v", d)
	}
	pub := b.Declare(domain.Resource{Key: "p", Tags: map[string]string{domain.TagVisibility: "public"}})
	if pub.Private || !pub.Public {
		t.Fatalf("%+v", pub)
	}
	b.DefaultVisibility = "private"
	if !b.Declare(domain.Resource{Key: "u"}).Private {
		t.Fatal("default visibility private must apply to undeclared resources")
	}
	role := domain.Resource{Type: "aws.iam.role", Attributes: map[string]any{"path": "/workload/app/"}}
	if !b.RequiresBoundary(role) {
		t.Fatal("workload path requires a boundary")
	}
	if !b.RequiresDeletionProtection(Declarations{Critical: true}) || b.RequiresDeletionProtection(Declarations{}) {
		t.Fatal("critical_only mode")
	}
}

func TestListenRestrictedToLoopback(t *testing.T) {
	p := &Process{}
	if err := p.CheckListen("127.0.0.1:8080"); err != nil {
		t.Fatal(err)
	}
	if err := p.CheckListen("0.0.0.0:8080"); err == nil {
		t.Fatal("non-loopback must be refused without CSPM_ALLOW_REMOTE")
	}
	p.AllowRemote = true
	if err := p.CheckListen("0.0.0.0:8080"); err != nil {
		t.Fatal(err)
	}
}

func TestOrganizationPolicies(t *testing.T) {
	b, err := ReadBaseline(strings.NewReader(`{"schema_version":"1","organization_policies":{"service_control_policies":[
		[{"Statement":{"Effect":"Allow","Action":"*","Resource":"*"}}],
		[{"Statement":{"Effect":"Allow","Action":"*","Resource":"*"}},{"Statement":{"Effect":"Deny","Action":"s3:DeleteBucket","Resource":"*"}}]]}}`))
	if err != nil {
		t.Fatal(err)
	}
	scps, rcps := b.OrgStatements()
	if len(scps) != 2 || len(scps[1]) != 2 || rcps != nil {
		t.Fatalf("levels: %d, rcps %v", len(scps), rcps)
	}
	if s, r := (&Baseline{}).OrgStatements(); s != nil || r != nil {
		t.Fatal("not supplied must stay nil")
	}
	if _, err := ReadBaseline(strings.NewReader(`{"schema_version":"1","organization_policies":{"service_control_policies":[[]]}}`)); err == nil {
		t.Fatal("an empty level must be rejected")
	}
	if _, err := ReadBaseline(strings.NewReader(`{"schema_version":"1","organization_policies":{"service_control_policies":[[{"Version":"2012-10-17"}]]}}`)); err == nil {
		t.Fatal("a policy without statements must be rejected")
	}
}
