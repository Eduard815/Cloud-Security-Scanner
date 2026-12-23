package terraform

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cloud-security-scanner/internal/domain"
)

var fixtures = filepath.Join("..", "..", "..", "lab", "fixtures", "terraform")

func load(t *testing.T, name string) *Plan {
	t.Helper()
	f, err := os.Open(filepath.Join(fixtures, name))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	p, err := Decode(f, DefaultLimits)
	if err != nil {
		t.Fatalf("decode %s: %v", name, err)
	}
	return p
}

func byAddr(res *Result) map[string]domain.RawRecord {
	m := map[string]domain.RawRecord{}
	for _, r := range res.Records {
		m[r.NativeID] = r
	}
	return m
}

func TestDecodeRejectsHostileInput(t *testing.T) {
	cases := map[string]struct {
		body string
		lim  Limits
		want error
	}{
		"too large":     {`{"format_version":"1.2","planned_values":{"root_module":{}}}`, Limits{MaxBytes: 10, MaxDepth: 64, MaxResources: 10, MaxModules: 10}, ErrTooLarge},
		"invalid json":  {`{"format_version":`, DefaultLimits, ErrInvalidJSON},
		"trailing data": {`{"format_version":"1.2","planned_values":{"root_module":{}}} {}`, DefaultLimits, ErrInvalidJSON},
		"major 2":       {`{"format_version":"2.0","planned_values":{"root_module":{}}}`, DefaultLimits, ErrUnsupportedVersion},
		"not a plan":    {`{"format_version":"1.0"}`, DefaultLimits, ErrNotAPlan},
		"too many":      {`{"format_version":"1.2","planned_values":{"root_module":{"resources":[{},{},{}]}}}`, Limits{MaxBytes: 1 << 20, MaxDepth: 64, MaxResources: 2, MaxModules: 10}, ErrTooManyResources},
	}
	for name, c := range cases {
		_, err := Decode(strings.NewReader(c.body), c.lim)
		if !errors.Is(err, c.want) {
			t.Errorf("%s: want %v got %v", name, c.want, err)
		}
	}
	f, _ := os.Open(filepath.Join(fixtures, "hostile-deep.plan.json"))
	defer f.Close()
	if _, err := Decode(f, DefaultLimits); !errors.Is(err, ErrTooDeep) {
		t.Errorf("deep: want ErrTooDeep got %v", err)
	}
	g, _ := os.Open(filepath.Join(fixtures, "invalid-format-version.plan.json"))
	defer g.Close()
	if _, err := Decode(g, DefaultLimits); !errors.Is(err, ErrUnsupportedVersion) {
		t.Errorf("format 2.0: got %v", err)
	}
}

func TestAcceptsCompatibleMinorAndExtraFields(t *testing.T) {
	body := `{"format_version":"1.9","future_field":{"x":1},"planned_values":{"root_module":{"resources":[]}}}`
	if _, err := Decode(strings.NewReader(body), DefaultLimits); err != nil {
		t.Fatalf("compatible minor version must be accepted: %v", err)
	}
}

func TestSensitiveAndNonAllowlistedValuesNeverPersist(t *testing.T) {
	res := Map(load(t, "golden-web.plan.json"), "ws", time.Unix(0, 0))
	b, _ := json.Marshal(res)
	for _, s := range []string{"CSPM-CANARY", "DB_PASSWORD", "user_data", "password"} {
		if bytes.Contains(b, []byte(s)) {
			t.Errorf("import output contains %q", s)
		}
	}
}

func TestUnknownIsSeparateFromNull(t *testing.T) {
	res := Map(load(t, "golden-web.plan.json"), "ws", time.Unix(0, 0))
	m := byAddr(res)
	logs := m["aws_s3_bucket.logs"]
	if !containsStr(logs.Unknown, "name") {
		t.Errorf("bucket_prefix bucket name must be UNKNOWN, hints=%v", logs.Unknown)
	}
	web := m["aws_iam_role.web"]
	if v, _ := get(&web, "permissions_boundary_arn"); v != "" {
		t.Errorf("null optional boundary must be known-empty, got %v", v)
	}
	sg := m["aws_security_group.internal"]
	ing, _ := get(&sg, "ingress")
	if list, _ := ing.([]any); len(list) != 1 {
		t.Errorf("standalone ingress rule must be merged into the SG, got %v", ing)
	}
	pa := m["aws_s3_bucket.public_assets"]
	if v, _ := get(&pa, "policy_status.is_public"); v != true || !containsStr(pa.Derived, "policy_status.is_public") {
		t.Errorf("public policy must be derived public, got %v derived=%v", v, pa.Derived)
	}
	cd := m["aws_s3_bucket.customer_data"]
	if v, _ := get(&cd, "public_access_block.block_public_policy"); v != false {
		t.Errorf("BPA must be merged from the child resource, got %v", v)
	}
	if v, _ := get(&cd, "encryption.source"); v != "aws_default" {
		t.Errorf("AWS default encryption must be recorded, got %v", v)
	}
}

func TestSummaryActionsAndCoverage(t *testing.T) {
	res := Map(load(t, "golden-web.plan.json"), "ws", time.Unix(0, 0))
	if len(res.Summary.DeleteOnly) != 1 || res.Summary.DeleteOnly[0] != "aws_s3_bucket.old_backups" {
		t.Errorf("delete-only: %v", res.Summary.DeleteOnly)
	}
	if len(res.Summary.Replaced) != 1 || res.Summary.Replaced[0] != "module.database.aws_db_instance.orders" {
		t.Errorf("replaced: %v", res.Summary.Replaced)
	}
	if res.Summary.DataSources != 1 {
		t.Errorf("data sources: %d", res.Summary.DataSources)
	}
	m := byAddr(res)
	if _, ok := m["aws_s3_bucket.old_backups"]; ok {
		t.Error("delete-only resource must not produce a record")
	}
	if db := m["module.database.aws_db_instance.orders"]; db.Terraform == nil || !db.Terraform.Replace {
		t.Error("replace must be flagged on the record")
	}
	// aws_lambda_function was the plan's unsupported type until ADR-0011.
	for _, c := range res.Coverage {
		if c.Collector == "terraform:aws_lambda_function" && c.Status != domain.CoverageComplete {
			t.Errorf("lambda coverage: %s", c.Status)
		}
	}
	other := Map(planOf(t, tfRes{addr: "aws_athena_workgroup.w", values: map[string]any{"name": "w"}}), "ws", time.Unix(0, 0))
	unsupported := false
	for _, c := range other.Coverage {
		if c.Collector == "terraform:aws_athena_workgroup" && c.Status == domain.CoverageUnsupported {
			unsupported = true
		}
	}
	if !unsupported {
		t.Error("unsupported type must appear in coverage")
	}
}

func TestMapIsDeterministic(t *testing.T) {
	p := load(t, "golden-web.plan.json")
	a, _ := json.Marshal(Map(p, "ws", time.Unix(0, 0)))
	b, _ := json.Marshal(Map(p, "ws", time.Unix(0, 0)))
	if !bytes.Equal(a, b) {
		t.Fatal("map output not deterministic")
	}
}

func TestStripIndexes(t *testing.T) {
	cases := map[string]string{
		`module.a["x"].module.b[0]`: "module.a.module.b",
		`module.a["we]ird"]`:        "module.a",
		"module.storage":            "module.storage",
	}
	for in, want := range cases {
		if got := stripIndexes(in); got != want {
			t.Errorf("%s: want %s got %s", in, want, got)
		}
	}
}

// A rule that references another group (known only after apply) next to a known
// 0.0.0.0/0: the rule set stays UNKNOWN, but the known CIDRs are recorded, so a
// known exposure is not lost (EC2-04 v2 decides FAIL on them).
func TestKnownIngressCIDRsNextToUnknownParts(t *testing.T) {
	body := `{"format_version":"1.2","terraform_version":"1.17.3",
	"planned_values":{"root_module":{"resources":[
	 {"address":"aws_security_group.web","mode":"managed","type":"aws_security_group","name":"web","provider_name":"registry.terraform.io/hashicorp/aws",
	  "values":{"name":"web","ingress":[{"from_port":22,"to_port":22,"protocol":"tcp","cidr_blocks":["0.0.0.0/0"],"description":"ssh","security_groups":null,"ipv6_cidr_blocks":[]}],"egress":[]}},
	 {"address":"aws_security_group_rule.extra","mode":"managed","type":"aws_security_group_rule","name":"extra","provider_name":"registry.terraform.io/hashicorp/aws",
	  "values":{"type":"ingress","from_port":443,"to_port":443,"protocol":"tcp","cidr_blocks":["198.51.100.0/24"],"source_security_group_id":null}}]}},
	"resource_changes":[
	 {"address":"aws_security_group.web","mode":"managed","type":"aws_security_group","name":"web","provider_name":"registry.terraform.io/hashicorp/aws",
	  "change":{"actions":["create"],"before":null,
	   "after":{"name":"web","ingress":[{"from_port":22,"to_port":22,"protocol":"tcp","cidr_blocks":["0.0.0.0/0"],"description":"ssh","security_groups":null,"ipv6_cidr_blocks":[]}],"egress":[]},
	   "after_unknown":{"id":true,"ingress":[{"security_groups":true}]}}},
	 {"address":"aws_security_group_rule.extra","mode":"managed","type":"aws_security_group_rule","name":"extra","provider_name":"registry.terraform.io/hashicorp/aws",
	  "change":{"actions":["create"],"before":null,
	   "after":{"type":"ingress","from_port":443,"to_port":443,"protocol":"tcp","cidr_blocks":["198.51.100.0/24"],"source_security_group_id":null},
	   "after_unknown":{"security_group_id":true,"source_security_group_id":true}}}],
	"configuration":{"provider_config":{"aws":{"name":"aws","expressions":{"region":{"constant_value":"eu-central-1"}}}},
	 "root_module":{"resources":[
	  {"address":"aws_security_group.web","mode":"managed","type":"aws_security_group","name":"web","provider_config_key":"aws","expressions":{}},
	  {"address":"aws_security_group_rule.extra","mode":"managed","type":"aws_security_group_rule","name":"extra","provider_config_key":"aws",
	   "expressions":{"security_group_id":{"references":["aws_security_group.web.id","aws_security_group.web"]}}}]}}}`
	p, err := Decode(strings.NewReader(body), DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	sg := byAddr(Map(p, "ws", time.Unix(0, 0)))["aws_security_group.web"]
	if !containsStr(sg.Unknown, "ingress") {
		t.Errorf("a partly unknown rule set must stay UNKNOWN: %v", sg.Unknown)
	}
	got, _ := sg.Data["known_ingress_cidrs"].([]string)
	if strings.Join(got, ",") != "0.0.0.0/0,198.51.100.0/24" {
		t.Errorf("known CIDRs (inline and standalone rule): %v", got)
	}
}
