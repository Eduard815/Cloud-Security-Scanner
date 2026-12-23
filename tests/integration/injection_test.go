//go:build integration

package integration

import (
	"context"
	"encoding/json"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/neo4j/neo4j-go-driver/v5/neo4j"

	"cloud-security-scanner/internal/domain"
	"cloud-security-scanner/internal/graph"
	"cloud-security-scanner/internal/paths"
	"cloud-security-scanner/internal/service"
	"cloud-security-scanner/internal/store"
)

// Injection payloads in every free-text input stay data (SPEC §17 "injecție"): SQL on
// real PostgreSQL through the API (search, filters, a stored name) and Cypher on real
// Neo4j through the projector. Queries are parameterized; this proves it end to end.
var payloads = []string{
	`x'); DROP TABLE scans; --`,
	`' OR '1'='1`,
	`%' OR 1=1 --`,
	`\'; SELECT pg_sleep(5); --`,
	`"}) MATCH (n) DETACH DELETE n //`,
}

func TestInjectionInputsStayData(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	p := store.Principal{WorkspaceID: store.DefaultWorkspace, Role: "operator", Name: "it"}
	db, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close(ctx) }()
	count := func(table string) int {
		var n int
		// table names are constants of this test, never input
		if err := db.QueryRow(ctx, "SELECT count(*) FROM "+table).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	// A published DEMO snapshot to search in.
	demo, err := e.svc.CreateSource(ctx, p, service.CreateSourceRequest{Name: "inj-" + store.NewID()[:8], Provider: "aws", Mode: "DEMO",
		Scope: json.RawMessage(`{"account_id":"111122223333","regions":["eu-central-1"]}`)})
	if err != nil {
		t.Fatal(err)
	}
	sc, _, err := e.svc.CreateScan(ctx, p, service.CreateScanRequest{SourceID: demo.ID}, store.NewID())
	if err != nil {
		t.Fatal(err)
	}
	e.drain(t, func() bool {
		s, _ := e.st.GetScan(ctx, p.WorkspaceID, sc.ID)
		return s.Status == "PARTIAL" || s.Status == "COMPLETED"
	})
	scans, findings, resources := count("scans"), count("findings"), count("resources")

	for _, pl := range payloads {
		v := url.QueryEscape(pl)
		start := time.Now()
		for _, c := range []struct{ path, pattern string }{
			{"/api/v1/scans/" + sc.ID + "/resources?q=" + v + "&type=" + v + "&region=" + v, "/api/v1/scans/{id}/resources"},
			{"/api/v1/scans/" + sc.ID + "/findings?policy_id=" + v + "&severity=" + v + "&status=" + v, "/api/v1/scans/{id}/findings"},
		} {
			code, body := e.call(t, "GET", c.path, c.pattern, nil, nil)
			if code != 200 && code != 400 {
				t.Errorf("%q on %s: status %d %s", pl, c.pattern, code, truncate(body))
			}
			if code == 200 && strings.Contains(c.path, "resources") {
				var page struct {
					Items []json.RawMessage `json:"items"`
				}
				_ = json.Unmarshal(body, &page)
				if len(page.Items) != 0 {
					t.Errorf("%q matched %d resources: the payload was not treated as a literal", pl, len(page.Items))
				}
			}
		}
		if time.Since(start) > 4*time.Second {
			t.Errorf("%q: the requests took %s (pg_sleep executed?)", pl, time.Since(start))
		}
		// Stored verbatim as a source name, returned verbatim.
		code, body := e.call(t, "POST", "/api/v1/sources", "/api/v1/sources", map[string]any{"name": pl, "provider": "aws", "mode": "DEMO",
			"scope": map[string]any{"account_id": "111122223333", "regions": []string{"eu-central-1"}, "services": []string{}}}, nil)
		if code != 201 && code != 200 && code != 409 {
			t.Errorf("source named %q: status %d %s", pl, code, truncate(body))
		}
		if code == 201 || code == 200 {
			var src struct {
				Name string `json:"name"`
			}
			_ = json.Unmarshal(body, &src)
			if src.Name != pl {
				t.Errorf("name changed on the way: %q -> %q", pl, src.Name)
			}
		}
	}
	if count("scans") != scans || count("findings") != findings || count("resources") != resources {
		t.Fatalf("data changed: scans %d->%d findings %d->%d resources %d->%d", scans, count("scans"), findings, count("findings"), resources, count("resources"))
	}

	// Cypher: hostile names and keys are projected as values; nothing else is touched.
	if boltURL == "" {
		t.Log("Neo4j container not available: Cypher part NOT RUN")
		return
	}
	drv, err := neo4j.NewDriverWithContext(boltURL, neo4j.BasicAuth("neo4j", neo4jPassword, ""))
	if err != nil {
		t.Fatal(err)
	}
	defer drv.Close(ctx)
	sentinel := graph.FromParts("it-injection-sentinel", []graph.Node{{Key: "sentinel", Kind: "Resource", Type: "aws.s3.bucket", Name: "sentinel"}}, nil)
	proj := &graph.Neo4jProjector{Driver: drv, Database: "neo4j", BatchSize: 50}
	if err := proj.Build(ctx, sentinel); err != nil {
		t.Fatal(err)
	}
	sentinelNodes := func() int64 {
		res, err := neo4j.ExecuteQuery(ctx, drv, "MATCH (n {snapshot_id: $s}) RETURN count(n) AS c", map[string]any{"s": "it-injection-sentinel"},
			neo4j.EagerResultTransformer, neo4j.ExecuteQueryWithDatabase("neo4j"))
		if err != nil {
			t.Fatal(err)
		}
		c, _ := res.Records[0].Get("c")
		return c.(int64)
	}
	before := sentinelNodes()
	var nodes []graph.Node
	for i, pl := range payloads {
		nodes = append(nodes, graph.Node{Key: "k" + string(rune('a'+i)) + pl, Kind: "Resource", Type: "aws.s3.bucket", Name: pl, Classification: "sensitive"})
	}
	nodes = append(nodes, graph.Node{Key: "external", Kind: "ExternalExposure", Type: "external", Name: "internet"})
	rels := []domain.Relation{{From: "external", To: nodes[0].Key, Kind: "EXPOSED_TO", State: domain.RelObserved, EvidenceRef: pl0(), ObservedAt: time.Now()}}
	hostile := graph.FromParts("it-injection", nodes, rels)
	if err := proj.Build(ctx, hostile); err != nil {
		t.Fatalf("projection with hostile names: %v", err)
	}
	names := map[string]bool{}
	res, err := neo4j.ExecuteQuery(ctx, drv, "MATCH (n {snapshot_id: $s}) RETURN n.name AS name", map[string]any{"s": "it-injection"},
		neo4j.EagerResultTransformer, neo4j.ExecuteQueryWithDatabase("neo4j"))
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range res.Records {
		n, _ := r.Get("name")
		s, _ := n.(string)
		names[s] = true
	}
	for _, pl := range payloads {
		if !names[pl] {
			t.Errorf("name %q not stored verbatim in Neo4j", pl)
		}
	}
	if after := sentinelNodes(); before == 0 || after != before {
		t.Fatalf("another snapshot was touched by the hostile projection: %d nodes before, %d after", before, after)
	}
	if _, err := (&paths.Neo4jAnalyzer{Driver: drv, Database: "neo4j"}).Find(ctx, "it-injection", paths.DefaultQuery(), nil); err != nil {
		t.Fatalf("path analysis over hostile names: %v", err)
	}
}

func pl0() string { return payloads[0] }
