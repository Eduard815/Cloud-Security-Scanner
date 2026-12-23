package scan_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cloud-security-scanner/internal/collect/fixture"
	"cloud-security-scanner/internal/config"
	"cloud-security-scanner/internal/domain"
	"cloud-security-scanner/internal/policy"
	"cloud-security-scanner/internal/scan"
)

var repo = filepath.Join("..", "..")

type expectation struct {
	Fixture             string `json:"fixture"`
	Workspace           string `json:"workspace"`
	ExpectedResources   int    `json:"expected_resources"`
	ExpectedEvaluations []struct {
		Address  string        `json:"address"`
		PolicyID string        `json:"policy_id"`
		Status   domain.Status `json:"status"`
	} `json:"expected_evaluations"`
	ExpectedPaths []struct {
		Nodes      []string `json:"nodes"`
		Relations  []string `json:"relations"`
		Confidence string   `json:"confidence"`
	} `json:"expected_paths"`
	TopChoke       string   `json:"expected_top_choke_point"`
	MustNotPathsTo []string `json:"must_not_find_paths_to"`
	MustNotContain []string `json:"must_not_contain"`
}

func runGolden(t *testing.T, at time.Time) (*scan.Result, expectation) {
	t.Helper()
	var exp expectation
	b, err := os.ReadFile(filepath.Join(repo, "lab", "expected", "terraform", "golden-web.expected-v2.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &exp); err != nil {
		t.Fatal(err)
	}
	loaded, err := fixture.LoadFile(filepath.Join(repo, exp.Fixture), exp.Workspace, at)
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
	res, err := scan.New(eng).Run(context.Background(), scan.Input{
		Workspace: exp.Workspace, SnapshotID: "snap-golden", Provider: loaded.Provider, Scope: loaded.Scope,
		Records: loaded.Records, Coverage: loaded.Coverage, Baseline: base, Now: at,
	})
	if err != nil {
		t.Fatal(err)
	}
	return res, exp
}

func key(ws, addr string) string { return domain.TerraformKey(ws, addr) }

func TestGoldenTerraformPlan(t *testing.T) {
	at := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	res, exp := runGolden(t, at)
	if len(res.Resources) != exp.ExpectedResources {
		t.Errorf("resources: want %d got %d", exp.ExpectedResources, len(res.Resources))
	}
	got := map[string]domain.Status{}
	for _, e := range res.Evaluations {
		got[e.ResourceKey+"|"+e.PolicyID] = e.Status
	}
	if len(got) != len(exp.ExpectedEvaluations) {
		t.Errorf("evaluations: want %d got %d", len(exp.ExpectedEvaluations), len(got))
	}
	for _, e := range exp.ExpectedEvaluations {
		k := key(exp.Workspace, e.Address) + "|" + e.PolicyID
		if got[k] != e.Status {
			t.Errorf("%s %s: want %s got %q", e.Address, e.PolicyID, e.Status, got[k])
		}
	}
	if res.Status != domain.ScanCompleted {
		t.Errorf("status: %s", res.Status)
	}
	// Potential paths: every labelled path found with the labelled confidence, nothing else.
	found := map[string]string{}
	for _, p := range res.Paths.Paths {
		found[strings.Join(p.NodeKeys, ">")+"|"+strings.Join(p.RelationKinds, ",")] = string(p.Confidence)
		if p.Disclaimer == "" {
			t.Error("path without disclaimer")
		}
		for _, n := range exp.MustNotPathsTo {
			if p.Destination == key(exp.Workspace, n) {
				t.Errorf("unexpected path to %s", n)
			}
		}
	}
	for _, ep := range exp.ExpectedPaths {
		nodes := make([]string, len(ep.Nodes))
		for i, n := range ep.Nodes {
			if n == "external" {
				nodes[i] = n
			} else {
				nodes[i] = key(exp.Workspace, n)
			}
		}
		k := strings.Join(nodes, ">") + "|" + strings.Join(ep.Relations, ",")
		if c, ok := found[k]; !ok {
			t.Errorf("labelled path not found: %s", k)
		} else if c != ep.Confidence {
			t.Errorf("path %s: confidence want %s got %s", k, ep.Confidence, c)
		}
		delete(found, k)
	}
	for k := range found {
		t.Errorf("unlabelled path reported: %s", k)
	}
	if len(res.Paths.ChokePoints) == 0 || res.Paths.ChokePoints[0].NodeKey != key(exp.Workspace, exp.TopChoke) {
		t.Errorf("top choke point: %+v", res.Paths.ChokePoints)
	}
	// Secret canary and non-allow-listed attributes never reach the output.
	out, _ := json.Marshal(res)
	for _, s := range exp.MustNotContain {
		if strings.Contains(string(out), s) {
			t.Errorf("output contains forbidden string %q", s)
		}
	}
	// UNKNOWN never becomes a finding.
	for _, f := range res.Findings {
		if got[f.ResourceKey+"|"+f.PolicyID] != domain.StatusFail {
			t.Errorf("finding from non-FAIL evaluation: %s %s", f.ResourceKey, f.PolicyID)
		}
	}
}

func TestRerunIsDeterministic(t *testing.T) {
	at := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	a, _ := runGolden(t, at)
	b, _ := runGolden(t, at)
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	if string(ja) != string(jb) {
		t.Fatal("two runs on the same input differ")
	}
}

func TestCancelledScanProducesNoResult(t *testing.T) {
	loaded, err := fixture.LoadFile(filepath.Join(repo, "lab", "fixtures", "terraform", "golden-web.plan.json"), "ws", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	eng, _ := policy.NewDefault(context.Background())
	base, _ := config.DefaultBaseline()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	res, err := scan.New(eng).Run(ctx, scan.Input{Workspace: "ws", Provider: loaded.Provider, Scope: loaded.Scope, Records: loaded.Records, Coverage: loaded.Coverage, Baseline: base})
	if err == nil || res != nil {
		t.Fatalf("cancelled scan must not produce a result (res=%v err=%v)", res != nil, err)
	}
}

func TestPartialScanDoesNotResolveFindings(t *testing.T) {
	at := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	first, exp := runGolden(t, at)
	loaded, _ := fixture.LoadFile(filepath.Join(repo, exp.Fixture), exp.Workspace, at)
	eng, _ := policy.NewDefault(context.Background())
	base, _ := config.DefaultBaseline()
	// Second scan: same input but bucket records missing and coverage PARTIAL.
	var recs []domain.RawRecord
	for _, r := range loaded.Records {
		if r.Type != "aws.s3.bucket" {
			recs = append(recs, r)
		}
	}
	cov := append(domain.Coverage{}, loaded.Coverage...)
	cov = append(cov, domain.CoverageEntry{Collector: "aws.s3", Region: "global", Status: domain.CoveragePartial, ErrorCode: "AccessDenied"})
	second, err := scan.New(eng).Run(context.Background(), scan.Input{
		Workspace: exp.Workspace, Provider: loaded.Provider, Scope: loaded.Scope, Records: recs, Coverage: cov, Baseline: base,
		Now: at.Add(time.Hour), Previous: &scan.Previous{Complete: true, Findings: first.Findings},
	})
	if err != nil {
		t.Fatal(err)
	}
	if second.Status != domain.ScanPartial {
		t.Fatalf("want PARTIAL, got %s", second.Status)
	}
	for _, f := range second.Findings {
		if f.ResourceType == "aws.s3.bucket" && f.Lifecycle == domain.LifecycleResolved {
			t.Errorf("partial scan resolved %s %s", f.ResourceKey, f.PolicyID)
		}
	}
	persisting := 0
	for _, f := range second.Findings {
		if f.Lifecycle == domain.LifecyclePersisting {
			persisting++
		}
	}
	if persisting == 0 {
		t.Error("expected PERSISTING findings on the second scan")
	}
}
