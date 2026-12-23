package policy

import (
	"context"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/cover"
	"github.com/open-policy-agent/opa/v1/tester"
)

// regoCoverageFloor guards `opa test --coverage` (SPEC §17): the share of policy
// lines (rules and their library, not the tests) that the Rego tests execute.
const regoCoverageFloor = 90.0 // measured 92.9% on 2026-12-14 (50 rules, 27 Rego tests)

// TestRegoCoverage is `opa test --coverage policies/` in process: every Rego test
// passes and the policy code they exercise is reported (and must stay above the floor).
func TestRegoCoverage(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	modules, store, err := tester.Load([]string{filepath.Join("..", "..", "policies")}, nil)
	if err != nil {
		t.Fatal(err)
	}
	cov := cover.New()
	ch, err := tester.NewRunner().SetStore(store).SetModules(modules).SetCoverageQueryTracer(cov).RunTests(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for r := range ch {
		n++
		if r.Fail || r.Error != nil {
			t.Errorf("rego test %s.%s failed: %v", r.Package, r.Name, r.Error)
		}
	}
	policies := map[string]*ast.Module{}
	for name, m := range modules {
		if !strings.HasSuffix(name, "_test.rego") {
			policies[name] = m
		}
	}
	rep := cov.Report(policies)
	var low []string
	for name, f := range rep.Files {
		if c := f.Coverage; c < 100 {
			low = append(low, filepath.Base(filepath.Dir(name))+"/"+filepath.Base(name)+" "+ftoa(c))
		}
	}
	sort.Strings(low)
	t.Logf("%d Rego tests; coverage of %d policy files: %.1f%% (%d lines covered, %d not covered)", n, len(policies), rep.Coverage, rep.CoveredLines, rep.NotCoveredLines)
	t.Logf("files below 100%%: %s", strings.Join(low, ", "))
	if rep.Coverage < regoCoverageFloor {
		t.Errorf("Rego coverage %.1f%% fell below %.1f%%", rep.Coverage, regoCoverageFloor)
	}
}

func ftoa(f float64) string { return strconv.FormatFloat(f, 'f', 1, 64) + "%" }
