package paths

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"cloud-security-scanner/internal/domain"
	"cloud-security-scanner/internal/graph"
)

func TestGoldenLabelledGraphs(t *testing.T) {
	root := filepath.Join("..", "..")
	reps, err := RunGolden(context.Background(), root, filepath.Join(root, "lab", "expected", "paths"))
	if err != nil {
		t.Fatal(err)
	}
	if len(reps) < 15 {
		t.Fatalf("SPEC requires at least 15 labelled graphs, found %d", len(reps))
	}
	for _, r := range reps {
		if !r.Pass() {
			t.Errorf("%s: %v", r.CaseID, r.Problems)
		}
	}
}

func TestDeadlineTruncates(t *testing.T) {
	nodes := []graph.Node{{Key: graph.ExternalKey, Kind: graph.KindExternalExposure}, {Key: "s3:v", Kind: graph.KindResource, Classification: "sensitive"}}
	var rels []domain.Relation
	// Dense layered graph: many simple paths.
	for l := 0; l < 4; l++ {
		for i := 0; i < 12; i++ {
			k := fmt.Sprintf("n%d-%d", l, i)
			nodes = append(nodes, graph.Node{Key: k, Kind: graph.KindIdentity})
			if l == 0 {
				rels = append(rels, domain.Relation{From: graph.ExternalKey, To: k, Kind: graph.RelExposedTo, State: domain.RelObserved})
			} else {
				for j := 0; j < 12; j++ {
					rels = append(rels, domain.Relation{From: fmt.Sprintf("n%d-%d", l-1, j), To: k, Kind: graph.RelMayAssume, State: domain.RelInferred})
				}
			}
			if l == 3 {
				rels = append(rels, domain.Relation{From: k, To: "s3:v", Kind: graph.RelPolicyGrants, State: domain.RelInferred})
			}
		}
	}
	g := graph.FromParts("s", nodes, rels)
	q := DefaultQuery()
	q.MaxVisited = 1 << 30
	q.MaxPaths = 1 << 30
	q.Deadline = time.Millisecond
	out, err := Find(context.Background(), g, q, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !out.Truncated || out.TruncateReason != "deadline" {
		t.Fatalf("expected deadline truncation, got truncated=%v reason=%q paths=%d", out.Truncated, out.TruncateReason, len(out.Paths))
	}
}

func TestConfidenceRules(t *testing.T) {
	obs, inf, unk := domain.RelObserved, domain.RelInferred, domain.RelUnknown
	cases := []struct {
		kinds  []string
		states []domain.RelationState
		want   domain.Confidence
	}{
		{[]string{graph.RelExposedTo}, []domain.RelationState{obs}, domain.ConfidenceHigh},
		{[]string{graph.RelExposedTo, graph.RelRunsAs}, []domain.RelationState{obs, obs}, domain.ConfidenceHigh},
		{[]string{graph.RelExposedTo, graph.RelPolicyGrants}, []domain.RelationState{obs, inf}, domain.ConfidenceMedium},
		{[]string{graph.RelExposedTo, graph.RelPolicyGrants}, []domain.RelationState{unk, inf}, domain.ConfidenceLow},
		{[]string{graph.RelExposedTo, graph.RelMayAssume}, []domain.RelationState{obs, obs}, domain.ConfidenceMedium},
	}
	for _, c := range cases {
		if got := Confidence(c.kinds, c.states); got != c.want {
			t.Errorf("%v %v: want %s got %s", c.kinds, c.states, c.want, got)
		}
	}
}
