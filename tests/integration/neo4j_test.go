//go:build integration

package integration

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/neo4j/neo4j-go-driver/v5/neo4j"

	"cloud-security-scanner/internal/graph"
	"cloud-security-scanner/internal/paths"
)

// TestNeo4jProjectionAgreesWithMemory projects every labelled graph into Neo4j,
// checks idempotent rebuilds and compares the Cypher analyzer with the
// in-memory analyzer on the same input.
func TestNeo4jProjectionAgreesWithMemory(t *testing.T) {
	needDocker(t)
	if boltURL == "" {
		t.Skip("Neo4j container not available: NOT RUN")
	}
	ctx := context.Background()
	drv, err := neo4j.NewDriverWithContext(boltURL, neo4j.BasicAuth("neo4j", neo4jPassword, ""))
	if err != nil {
		t.Fatal(err)
	}
	defer drv.Close(ctx)
	deadline := time.Now().Add(60 * time.Second)
	for drv.VerifyConnectivity(ctx) != nil && time.Now().Before(deadline) {
		time.Sleep(time.Second)
	}
	proj := &graph.Neo4jProjector{Driver: drv, Database: "neo4j", BatchSize: 50}
	an := &paths.Neo4jAnalyzer{Driver: drv, Database: "neo4j"}
	files, _ := filepath.Glob(filepath.Join(repo, "lab", "fixtures", "paths", "*.json"))
	if len(files) < 15 {
		t.Fatalf("expected labelled graphs, found %d", len(files))
	}
	for _, f := range files {
		var fx paths.GoldenFixture
		b, _ := readFile(f)
		if err := json.Unmarshal(b, &fx); err != nil {
			t.Fatal(err)
		}
		if fx.CaseID == "path-009" {
			continue // visit-limit semantics are specific to the in-memory DFS (documented)
		}
		g := graph.FromParts("it-"+fx.CaseID, fx.Nodes, fx.Relations)
		for i := 0; i < 2; i++ { // second build must be idempotent
			if err := proj.Build(ctx, g); err != nil {
				t.Fatalf("%s build %d: %v", fx.CaseID, i, err)
			}
		}
		mem, _ := paths.Find(ctx, g, paths.DefaultQuery(), nil)
		neo, err := an.Find(ctx, g.SnapshotID, paths.DefaultQuery(), nil)
		if err != nil {
			t.Fatalf("%s: %v", fx.CaseID, err)
		}
		if keys(mem) != keys(neo) {
			t.Errorf("%s: memory and Neo4j disagree\nmemory: %s\nneo4j:  %s", fx.CaseID, keys(mem), keys(neo))
		}
	}
}

func keys(o paths.Outcome) string {
	var out []string
	for _, p := range o.Paths {
		out = append(out, strings.Join(p.NodeKeys, ">")+"/"+string(p.Confidence))
	}
	sortStrings(out)
	return strings.Join(out, " | ")
}
