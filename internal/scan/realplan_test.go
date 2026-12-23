package scan_test

// The synthetic golden plan against a real `terraform plan` of the same lab code
// (lab/generate/make_real_plan.py, terraform 1.17.3, hashicorp/aws 5.80.0, offline).
// The synthetic plan models existing infrastructure (resources no-op, ARNs known);
// the real plan is a first plan, where an ARN is known only after apply. The only
// accepted difference is that one: the auditor role trusts aws_iam_role.web.arn, so
// its trust policy is unknown and IAM-03 must be UNKNOWN (never guessed), and the
// two potential paths that need that trust disappear instead of being invented.

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cloud-security-scanner/internal/collect/fixture"
	"cloud-security-scanner/internal/config"
	"cloud-security-scanner/internal/domain"
	"cloud-security-scanner/internal/paths"
	"cloud-security-scanner/internal/policy"
	"cloud-security-scanner/internal/scan"
)

func scanPlanFile(t *testing.T, name string, at time.Time) *scan.Result {
	t.Helper()
	const ws = "lab/golden-web/default"
	loaded, err := fixture.LoadFile(filepath.Join(repo, "lab", "fixtures", "terraform", name), ws, at)
	if err != nil {
		t.Fatal(err)
	}
	eng, err := policy.NewDefault(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	base, err := config.DefaultBaseline()
	if err != nil {
		t.Fatal(err)
	}
	res, err := scan.New(eng).Run(context.Background(), scan.Input{Workspace: ws, SnapshotID: "snap-" + name, Provider: loaded.Provider,
		Scope: loaded.Scope, Records: loaded.Records, Coverage: loaded.Coverage, Baseline: base, Now: at})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestRealTerraformPlanAgreesWithSyntheticFixture(t *testing.T) {
	at := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	synthetic := scanPlanFile(t, "golden-web.plan.json", at)
	real := scanPlanFile(t, "golden-web.real.plan.json", at)

	addr := func(k string) string { return k[strings.LastIndex(k, ":")+1:] }
	statuses := func(r *scan.Result) map[string]domain.Status {
		m := map[string]domain.Status{}
		for _, e := range r.Evaluations {
			m[e.PolicyID+" "+addr(e.ResourceKey)] = e.Status
		}
		return m
	}
	s, r := statuses(synthetic), statuses(real)
	if len(s) != len(r) {
		t.Fatalf("evaluations: synthetic %d, real %d", len(s), len(r))
	}
	const expected = "IAM-03 aws_iam_role.auditor"
	for k, st := range s {
		switch {
		case k == expected:
			if st != domain.StatusFail || r[k] != domain.StatusUnknown {
				t.Errorf("%s: want synthetic FAIL and real UNKNOWN (trust policy known only after apply), got %s / %s", k, st, r[k])
			}
		case r[k] != st:
			t.Errorf("%s: synthetic %s, real %s", k, st, r[k])
		}
	}

	route := func(p paths.Path) string {
		parts := make([]string, len(p.NodeKeys))
		for i, n := range p.NodeKeys {
			parts[i] = addr(n)
		}
		return strings.Join(parts, " > ") + " " + string(p.Confidence)
	}
	synthRoutes := map[string]bool{}
	for _, p := range synthetic.Paths.Paths {
		synthRoutes[route(p)] = true
	}
	for _, p := range real.Paths.Paths {
		if !synthRoutes[route(p)] {
			t.Errorf("path in the real plan only: %s", route(p))
		}
		delete(synthRoutes, route(p))
	}
	for rt := range synthRoutes {
		if !strings.Contains(rt, "aws_iam_role.auditor") {
			t.Errorf("synthetic path missing from the real plan for another reason: %s", rt)
		}
	}
	if len(real.Paths.Paths) != 2 || len(synthetic.Paths.Paths) != 4 {
		t.Errorf("paths: synthetic %d (want 4), real %d (want 2)", len(synthetic.Paths.Paths), len(real.Paths.Paths))
	}
}
