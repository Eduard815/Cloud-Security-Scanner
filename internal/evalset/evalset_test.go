package evalset

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cloud-security-scanner/internal/config"
	"cloud-security-scanner/internal/domain"
	"cloud-security-scanner/internal/policy"
)

var setPath = filepath.Join("..", "..", "lab", "expected", "eval-set-v1.json")

func TestFrozenSetLoadsAndHasEnoughLabelledCases(t *testing.T) {
	s, hash, err := Load(setPath)
	if err != nil {
		t.Fatal(err)
	}
	if !s.Frozen || len(hash) != 64 {
		t.Fatal("set must be frozen and hashed")
	}
	if len(s.Cases) < 100 {
		t.Fatalf("SPEC requires at least 100 labelled cases, got %d", len(s.Cases))
	}
	seen := map[domain.Status]bool{}
	for _, c := range s.Cases {
		seen[c.ExpectedStatus] = true
		if c.CaseID == "" || c.PolicyID == "" || c.Reason == "" {
			t.Fatalf("incomplete case %+v", c)
		}
	}
	for _, st := range []domain.Status{domain.StatusPass, domain.StatusFail, domain.StatusUnknown, domain.StatusNotApplicable} {
		if !seen[st] {
			t.Errorf("no case labelled %s", st)
		}
	}
}

func TestModifiedSetIsRejected(t *testing.T) {
	b, err := os.ReadFile(setPath)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	p := filepath.Join(dir, "eval-set-v1.json")
	sum, _ := os.ReadFile(strings.TrimSuffix(setPath, ".json") + ".sha256")
	if err := os.WriteFile(p, append(b, ' '), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "eval-set-v1.sha256"), sum, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Load(p); err == nil {
		t.Fatal("a changed frozen set must be rejected")
	}
}

func TestMetricsDefinitions(t *testing.T) {
	m := &Metrics{}
	tally(m, domain.StatusFail, domain.StatusFail)    // TP
	tally(m, domain.StatusPass, domain.StatusFail)    // FP
	tally(m, domain.StatusFail, domain.StatusUnknown) // FN: UNKNOWN on an expected FAIL
	tally(m, domain.StatusFail, domain.StatusError)   // FN: ERROR on an expected FAIL
	tally(m, domain.StatusPass, domain.StatusPass)
	m.finish()
	if m.TP != 1 || m.FP != 1 || m.FN != 2 {
		t.Fatalf("%+v", m)
	}
	if *m.Precision != 0.5 || *m.Recall != 1.0/3 {
		t.Fatalf("precision %v recall %v", *m.Precision, *m.Recall)
	}
	empty := &Metrics{}
	empty.finish()
	if empty.Precision != nil || empty.Recall != nil || empty.F1 != nil {
		t.Fatal("zero denominators must give N/A")
	}
}

func TestRunProducesAReport(t *testing.T) {
	s, hash, err := Load(setPath)
	if err != nil {
		t.Fatal(err)
	}
	eng, err := policy.NewDefault(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	base, _ := config.DefaultBaseline()
	rep, err := Run(context.Background(), s, hash, eng, base)
	if err != nil {
		t.Fatal(err)
	}
	// Cases labelled for an older rule version are listed as stale, not scored.
	if rep.Overall.Cases+casesIn(rep.CoverageRules)+len(rep.Stale) != len(s.Cases) {
		t.Fatal("every case must be counted once")
	}
	if !strings.Contains(rep.Markdown(), "Confusion matrix") {
		t.Fatal("markdown report incomplete")
	}
}

func casesIn(m map[string]*Metrics) int {
	n := 0
	for _, x := range m {
		n += x.Cases
	}
	return n
}
