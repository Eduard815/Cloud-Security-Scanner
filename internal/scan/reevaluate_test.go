package scan

// Unit test on hand-built results (no plan, no engine).

import (
	"reflect"
	"testing"

	"cloud-security-scanner/internal/domain"
)

func TestReevaluateTargetAndRegressions(t *testing.T) {
	const key = "tf:lab:aws_s3_bucket.data"
	before := &Result{Findings: []domain.Finding{{Fingerprint: "a", PolicyID: "S3-01", ResourceKey: key}, {Fingerprint: "b", PolicyID: "S3-04", ResourceKey: key}}}
	fixed := &Result{
		Evaluations: []domain.Evaluation{{PolicyID: "S3-01", ResourceKey: key, Status: domain.StatusPass}},
		Findings:    []domain.Finding{{Fingerprint: "b", PolicyID: "S3-04", ResourceKey: key}},
	}
	if pass, reg := Reevaluate(before, fixed, key, "S3-01"); !pass || len(reg) != 0 {
		t.Fatalf("fixed target, nothing new: pass=%v regressions=%v", pass, reg)
	}
	worse := &Result{
		Evaluations: []domain.Evaluation{{PolicyID: "S3-01", ResourceKey: key, Status: domain.StatusPass}},
		Findings:    []domain.Finding{{Fingerprint: "c", PolicyID: "EC2-04", ResourceKey: "tf:lab:sg"}, {Fingerprint: "b", PolicyID: "S3-04", ResourceKey: key}},
	}
	if pass, reg := Reevaluate(before, worse, key, "S3-01"); !pass || !reflect.DeepEqual(reg, []string{"EC2-04 tf:lab:sg"}) {
		t.Fatalf("new finding is a regression: pass=%v regressions=%v", pass, reg)
	}
	unknown := &Result{Evaluations: []domain.Evaluation{{PolicyID: "S3-01", ResourceKey: key, Status: domain.StatusUnknown}}}
	if pass, _ := Reevaluate(before, unknown, key, "S3-01"); pass {
		t.Fatal("UNKNOWN on the target is not a PASS")
	}
}
