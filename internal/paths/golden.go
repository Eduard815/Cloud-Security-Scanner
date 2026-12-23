package paths

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"cloud-security-scanner/internal/domain"
	"cloud-security-scanner/internal/graph"
)

// GoldenCase is a labelled graph and its expected outcome (lab/expected/paths).
type GoldenCase struct {
	CaseID          string `json:"case_id"`
	SnapshotFixture string `json:"snapshot_fixture"`
	ExpectedPaths   []struct {
		Nodes      []string `json:"nodes"`
		Relations  []string `json:"relations"`
		Confidence string   `json:"expected_confidence"`
	} `json:"expected_paths"`
	ExpectedChokePoints []string `json:"expected_choke_points"`
	MustNotFind         []struct {
		AnyPathTo string `json:"any_path_to"`
	} `json:"must_not_find"`
	ExpectTruncated bool `json:"expect_truncated"`
	MinPaths        int  `json:"min_paths"`
	Query           struct {
		Destination string `json:"destination"`
	} `json:"query"`
}

// GoldenFixture is the graph of a labelled case.
type GoldenFixture struct {
	CaseID    string            `json:"case_id"`
	Nodes     []graph.Node      `json:"nodes"`
	Relations []domain.Relation `json:"relations"`
}

// GoldenReport is the outcome of one labelled case.
type GoldenReport struct {
	CaseID             string   `json:"case_id"`
	LabelledPaths      int      `json:"labelled_paths"`
	FoundLabelled      int      `json:"found_labelled"`
	ConfidenceAgree    int      `json:"confidence_agree"`
	UnlabelledReported int      `json:"unlabelled_reported"`
	ChokePointsCorrect bool     `json:"choke_points_correct"`
	TruncationCorrect  bool     `json:"truncation_correct"`
	MustNotViolations  int      `json:"must_not_violations"`
	Deterministic      bool     `json:"deterministic"`
	Problems           []string `json:"problems,omitempty"`
}

// Pass reports whether every check of the case passed.
func (r GoldenReport) Pass() bool { return len(r.Problems) == 0 }

func pathKey(nodes, rels []string) string {
	return strings.Join(nodes, ">") + "|" + strings.Join(rels, ",")
}

// RunGolden evaluates every case in expectedDir against fixtures resolved from repoRoot.
func RunGolden(ctx context.Context, repoRoot, expectedDir string) ([]GoldenReport, error) {
	files, err := filepath.Glob(filepath.Join(expectedDir, "*.json"))
	if err != nil {
		return nil, err
	}
	sort.Strings(files)
	var out []GoldenReport
	for _, f := range files {
		var gc GoldenCase
		if err := readJSON(f, &gc); err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		var fx GoldenFixture
		if err := readJSON(filepath.Join(repoRoot, filepath.FromSlash(gc.SnapshotFixture)), &fx); err != nil {
			return nil, fmt.Errorf("%s: %w", gc.SnapshotFixture, err)
		}
		out = append(out, EvaluateCase(ctx, gc, fx))
	}
	return out, nil
}

// EvaluateCase compares the analyzer with one labelled case.
func EvaluateCase(ctx context.Context, gc GoldenCase, fx GoldenFixture) GoldenReport {
	rep := GoldenReport{CaseID: gc.CaseID, LabelledPaths: len(gc.ExpectedPaths)}
	g := graph.FromParts(fx.CaseID, fx.Nodes, fx.Relations)
	q := DefaultQuery()
	q.Destination = gc.Query.Destination
	o1, err := Find(ctx, g, q, nil)
	if err != nil {
		rep.Problems = append(rep.Problems, "find: "+err.Error())
		return rep
	}
	o2, _ := Find(ctx, g, q, nil)
	a, _ := json.Marshal(o1)
	b, _ := json.Marshal(o2)
	rep.Deterministic = string(a) == string(b)
	if !rep.Deterministic {
		rep.Problems = append(rep.Problems, "non-deterministic result")
	}
	found := map[string]domain.Confidence{}
	for _, p := range o1.Paths {
		found[pathKey(p.NodeKeys, p.RelationKinds)] = p.Confidence
		for _, m := range gc.MustNotFind {
			if p.Destination == m.AnyPathTo {
				rep.MustNotViolations++
				rep.Problems = append(rep.Problems, "path to forbidden destination "+m.AnyPathTo)
			}
		}
	}
	labelled := map[string]bool{}
	for _, ep := range gc.ExpectedPaths {
		k := pathKey(ep.Nodes, ep.Relations)
		labelled[k] = true
		c, ok := found[k]
		if !ok {
			rep.Problems = append(rep.Problems, "labelled path not found: "+k)
			continue
		}
		rep.FoundLabelled++
		if string(c) == ep.Confidence {
			rep.ConfidenceAgree++
		} else {
			rep.Problems = append(rep.Problems, fmt.Sprintf("confidence %s != %s for %s", c, ep.Confidence, k))
		}
	}
	if !gc.ExpectTruncated {
		for k := range found {
			if !labelled[k] {
				rep.UnlabelledReported++
				rep.Problems = append(rep.Problems, "unlabelled path: "+k)
			}
		}
	} else if len(o1.Paths) < gc.MinPaths {
		rep.Problems = append(rep.Problems, fmt.Sprintf("truncated search returned %d paths, expected at least %d", len(o1.Paths), gc.MinPaths))
	}
	rep.TruncationCorrect = o1.Truncated == gc.ExpectTruncated
	if !rep.TruncationCorrect {
		rep.Problems = append(rep.Problems, fmt.Sprintf("truncated=%v expected %v", o1.Truncated, gc.ExpectTruncated))
	}
	top := topSet(o1.ChokePoints)
	want := append([]string(nil), gc.ExpectedChokePoints...)
	sort.Strings(want)
	rep.ChokePointsCorrect = strings.Join(top, ",") == strings.Join(want, ",")
	if !rep.ChokePointsCorrect {
		rep.Problems = append(rep.Problems, fmt.Sprintf("choke points %v expected %v", top, want))
	}
	return rep
}

func topSet(cps []ChokePoint) []string {
	if len(cps) == 0 {
		return []string{}
	}
	var out []string
	for _, c := range cps {
		if c.PathsCut == cps[0].PathsCut {
			out = append(out, c.NodeKey)
		}
	}
	sort.Strings(out)
	return out
}

func readJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}
