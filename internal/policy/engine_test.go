package policy

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/open-policy-agent/opa/v1/tester"

	"cloud-security-scanner/internal/domain"
)

var mvp = []string{"S3-01", "S3-02", "S3-03", "S3-04", "S3-05", "S3-06", "S3-07",
	"EC2-01", "EC2-02", "EC2-03", "EC2-04", "EC2-05", "EC2-06", "EC2-07",
	"IAM-01", "IAM-02", "IAM-03", "IAM-04", "IAM-05", "IAM-06"}
var v = []string{"RDS-01", "RDS-02", "RDS-03", "RDS-04", "RDS-05", "CT-01", "CT-02", "CT-03", "DRIFT-01", "COVER-01"}

// e1 and e2 are the extension rules (SPEC §2: E1 Kubernetes, 10 rules; E2 Azure, 8-10 rules).
var e1 = []string{"K8S-01", "K8S-02", "K8S-03", "K8S-04", "K8S-05", "K8S-06", "K8S-07", "K8S-08", "K8S-09", "K8S-10"}
var e2 = []string{"AZ-STG-01", "AZ-STG-02", "AZ-STG-03", "AZ-STG-04", "AZ-STG-05", "AZ-NSG-01", "AZ-NSG-02", "AZ-VM-01", "AZ-VM-02", "AZ-VM-03"}

func engine(t *testing.T) *Engine {
	t.Helper()
	e, err := NewDefault(context.Background())
	if err != nil {
		t.Fatalf("compile bundle: %v", err)
	}
	return e
}

// c1 is the coverage extension (ADR-0011).
var c1 = []string{"KMS-01", "KMS-02", "LAMBDA-01", "LAMBDA-02", "DDB-01", "SQS-01", "SQS-02", "SNS-01", "SNS-02",
	"ELB-01", "ELB-02", "ELB-03", "ECR-01", "ECR-02", "ECR-03", "EKS-01", "EKS-02", "EKS-03",
	"IAM-07", "IAM-08", "IAM-09", "IAM-10", "IAM-11", "EC2-08", "GD-01", "CFG-01", "CF-01",
	"K8S-11", "K8S-12", "K8S-13", "K8S-14", "K8S-15", "K8S-16",
	"AZ-KV-01", "AZ-KV-02", "AZ-SQL-01", "AZ-SQL-02", "AZ-APP-01"}

func TestCatalogRulesWithLevels(t *testing.T) {
	e := engine(t)
	if got := len(e.Policies()); got != 88 {
		t.Fatalf("want 30 V rules + 10 E1 + 10 E2 + 38 C1 = 88 policies, got %d", got)
	}
	for level, ids := range map[string][]string{"E1": e1, "E2": e2, "C1": c1} {
		for _, id := range ids {
			if p, ok := e.Policy(id); !ok || p.Level != level {
				t.Errorf("%s: missing or not level %s", id, level)
			}
		}
	}
	for _, id := range mvp {
		p, ok := e.Policy(id)
		if !ok || p.Level != "M" {
			t.Errorf("%s: missing or not level M", id)
		}
	}
	for _, id := range v {
		p, ok := e.Policy(id)
		if !ok || p.Level != "V" {
			t.Errorf("%s: missing or not level V", id)
		}
	}
	for _, id := range []string{"IAM-06", "COVER-01"} {
		if p, _ := e.Policy(id); !p.CoverageRule {
			t.Errorf("%s must be flagged coverage_rule", id)
		}
	}
	if len(e.BundleHash()) != 64 {
		t.Fatal("bundle hash missing")
	}
}

// TestRegoUnitTests is the in-process equivalent of `opa test policies/`.
func TestRegoUnitTests(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	results, err := tester.Run(ctx, filepath.Join("..", "..", "policies"))
	if err != nil {
		t.Fatalf("opa test: %v", err)
	}
	if len(results) < 4 {
		t.Fatalf("expected rego tests to run, got %d", len(results))
	}
	for _, r := range results {
		if r.Fail || r.Error != nil {
			t.Errorf("rego test %s.%s failed: err=%v output=%s", r.Package, r.Name, r.Error, string(r.Output))
		}
	}
}

type fixture struct {
	PolicyID string `json:"policy_id"`
	Package  string `json:"package"`
	Cases    []struct {
		Name        string         `json:"name"`
		Expect      domain.Status  `json:"expect"`
		EngineLevel bool           `json:"engine_level"`
		Input       map[string]any `json:"input"`
	} `json:"cases"`
}

// TestContractFixtures checks the four fixtures of every rule through the Go engine,
// including type-level NOT_APPLICABLE which the engine decides before Rego runs.
func TestContractFixtures(t *testing.T) {
	e := engine(t)
	for _, p := range e.Policies() {
		t.Run(p.ID, func(t *testing.T) {
			b, err := os.ReadFile(filepath.Join("..", "..", "policies", "tests", "fixtures", p.ID, "data.json"))
			if err != nil {
				t.Fatalf("fixture missing: %v", err)
			}
			var fx fixture
			if err := json.Unmarshal(b, &fx); err != nil {
				t.Fatal(err)
			}
			if fx.Package != p.Package {
				t.Fatalf("fixture package %s != %s", fx.Package, p.Package)
			}
			kinds := map[string]bool{}
			for _, c := range fx.Cases {
				kind := c.Name
				if strings.HasPrefix(kind, "unknown") {
					kind = "unknown"
				}
				kinds[kind] = true
				r := resourceFrom(c.Input)
				ctxv, _ := c.Input["context"].(map[string]any)
				ev := e.EvaluatePolicy(context.Background(), p, r, ctxv)
				if ev.Status != c.Expect {
					t.Errorf("%s: want %s got %s (%s)", c.Name, c.Expect, ev.Status, ev.ReasonCode)
				}
				if ev.PolicyID != p.ID || ev.PolicyVersion != p.Version || ev.ReasonCode == "" {
					t.Errorf("%s: incomplete result %+v", c.Name, ev)
				}
			}
			for _, k := range []string{"fail", "pass", "unknown", "not_applicable"} {
				if !kinds[k] {
					t.Errorf("fixture kind %q missing", k)
				}
			}
		})
	}
}

func resourceFrom(in map[string]any) domain.Resource {
	res, _ := in["resource"].(map[string]any)
	attrs, _ := res["attributes"].(map[string]any)
	typ, _ := res["type"].(string)
	states := map[string]domain.FieldState{}
	if fs, ok := in["field_states"].(map[string]any); ok {
		for k, v := range fs {
			s, _ := v.(string)
			states[k] = domain.FieldState(s)
		}
	}
	return domain.Resource{Key: "fixture:" + typ, Type: typ, Provider: "aws", Attributes: attrs, FieldStates: states}
}

func TestCapabilitiesRemoveExternalIO(t *testing.T) {
	for _, b := range Capabilities().Builtins {
		if b.Name == "http.send" || b.Name == "net.lookup_ip_addr" || b.Name == "time.now_ns" {
			t.Fatalf("builtin %s must be disabled", b.Name)
		}
	}
}

const meta = `# METADATA
# title: T-01 test
# custom:
#   policy_id: T-01
#   version: 1
#   severity: low
#   level: M
#   applicable_types: [test.type]
`

func compileOne(t *testing.T, body string, opts Options) (*Engine, error) {
	t.Helper()
	fsys := fstest.MapFS{"b/t.rego": {Data: []byte(meta + body)}}
	return New(context.Background(), fsys, "b", opts)
}

func TestRuleUsingHTTPSendDoesNotCompile(t *testing.T) {
	_, err := compileOne(t, "package t.t01\nresult := http.send({\"method\": \"get\", \"url\": \"http://169.254.169.254/\"})\n", DefaultOptions)
	if err == nil {
		t.Fatal("expected compile error for http.send")
	}
}

func TestUndefinedOrInvalidResultIsError(t *testing.T) {
	cases := map[string]string{
		"package t.t01\nresult := {\"status\": \"PASS\"} if input.never\n":           "NO_RESULT",
		"package t.t01\nresult := {\"status\": \"MAYBE\", \"reason_code\": \"X\"}\n": "INVALID_RESULT",
		"package t.t01\nresult := \"PASS\"\n":                                        "INVALID_RESULT",
		"package t.t01\nresult := {\"status\": \"PASS\", \"reason_code\": \"A\"} if true\nresult := {\"status\": \"FAIL\", \"reason_code\": \"B\"} if true\n": "EVAL_ERROR",
	}
	for body, reason := range cases {
		e, err := compileOne(t, body, DefaultOptions)
		if err != nil {
			t.Fatalf("compile: %v", err)
		}
		p := e.Policies()[0]
		ev := e.EvaluatePolicy(context.Background(), p, domain.Resource{Key: "k", Type: "test.type"}, nil)
		if ev.Status != domain.StatusError || ev.ReasonCode != reason {
			t.Errorf("body %q: want ERROR/%s got %s/%s", body, reason, ev.Status, ev.ReasonCode)
		}
	}
}

func TestEvaluationDeadline(t *testing.T) {
	body := "package t.t01\nn := count([1 | some i in numbers.range(1, 4000); some j in numbers.range(1, 4000)])\nresult := {\"status\": \"PASS\", \"reason_code\": \"SLOW\"} if n > 0\n"
	e, err := compileOne(t, body, Options{Timeout: 5 * time.Millisecond, MaxInputBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	ev := e.EvaluatePolicy(context.Background(), e.Policies()[0], domain.Resource{Key: "k", Type: "test.type"}, nil)
	if ev.Status != domain.StatusError || ev.ReasonCode != "EVAL_TIMEOUT" {
		t.Fatalf("want ERROR/EVAL_TIMEOUT got %s/%s", ev.Status, ev.ReasonCode)
	}
}

func TestInputLimit(t *testing.T) {
	e, err := compileOne(t, "package t.t01\nresult := {\"status\": \"PASS\", \"reason_code\": \"OK\"}\n", Options{Timeout: time.Second, MaxInputBytes: 64})
	if err != nil {
		t.Fatal(err)
	}
	r := domain.Resource{Key: "k", Type: "test.type", Attributes: map[string]any{"big": strings.Repeat("x", 500)}}
	ev := e.EvaluatePolicy(context.Background(), e.Policies()[0], r, nil)
	if ev.Status != domain.StatusError || ev.ReasonCode != "INPUT_REJECTED" {
		t.Fatalf("want ERROR/INPUT_REJECTED got %s/%s", ev.Status, ev.ReasonCode)
	}
}

func TestDeterministicResults(t *testing.T) {
	e := engine(t)
	p, _ := e.Policy("EC2-04")
	r := domain.Resource{Key: "k", Type: "aws.ec2.security_group",
		Attributes:  map[string]any{"ingress": []any{map[string]any{"cidr_ipv4": []any{"0.0.0.0/0", "1.2.3.0/24"}, "cidr_ipv6": []any{"::/0"}}}},
		FieldStates: map[string]domain.FieldState{"ingress": domain.FieldKnown}}
	ctx := map[string]any{"approved_ingress_cidrs": []any{"10.0.0.0/8"}}
	first := e.EvaluatePolicy(context.Background(), p, r, ctx)
	for i := 0; i < 20; i++ {
		again := e.EvaluatePolicy(context.Background(), p, r, ctx)
		a, _ := json.Marshal(first)
		b, _ := json.Marshal(again)
		if string(a) != string(b) {
			t.Fatalf("non-deterministic: %s vs %s", a, b)
		}
	}
	if first.Status != domain.StatusFail {
		t.Fatalf("want FAIL got %s", first.Status)
	}
}
