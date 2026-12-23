package graph

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/neo4j/neo4j-go-driver/v5/neo4j"

	"cloud-security-scanner/internal/redact"
)

// Neo4jProjector writes a snapshot graph into Neo4j. Neo4j is a regenerable
// projection (ADR-0002): rebuilding is idempotent (MERGE), every node and
// relation carries snapshot_id, and the projection is marked READY only after
// node and relation counts match the source.
type Neo4jProjector struct {
	Driver    neo4j.DriverWithContext
	Database  string
	BatchSize int
}

// labelFor maps node kinds to labels (an allow list; labels are never taken from input).
var labelFor = map[string]string{
	KindResource: "Resource", KindIdentity: "Identity", KindNetworkControl: "NetworkControl", KindPolicy: "Policy",
	KindFinding: "Finding", KindDataClassification: "DataClassification", KindExternalExposure: "ExternalExposure",
}

var relTypes = map[string]bool{
	RelExposedTo: true, RelRunsAs: true, RelMayAssume: true, RelPolicyGrants: true, RelProtectedBy: true,
	RelInSubnet: true, RelHasProfile: true, RelAttaches: true, RelClassifiedAs: true, RelHasFinding: true,
	RelBoundTo: true,
}

// EnsureSchema creates the uniqueness constraint (idempotent).
func (p *Neo4jProjector) EnsureSchema(ctx context.Context) error {
	_, err := neo4j.ExecuteQuery(ctx, p.Driver, `CREATE CONSTRAINT cspm_node_key IF NOT EXISTS FOR (n:Node) REQUIRE (n.snapshot_id, n.key) IS UNIQUE`,
		nil, neo4j.EagerResultTransformer, neo4j.ExecuteQueryWithDatabase(p.Database))
	return err
}

// Build implements GraphProjector.Build (SPEC §4): idempotent MERGE in batches, then count verification.
func (p *Neo4jProjector) Build(ctx context.Context, g *Graph) error {
	if p.BatchSize <= 0 {
		p.BatchSize = 500
	}
	if err := p.EnsureSchema(ctx); err != nil {
		return err
	}
	snap := g.SnapshotID
	byKind := map[string][]map[string]any{}
	for _, n := range g.Nodes {
		label, ok := labelFor[n.Kind]
		if !ok {
			return fmt.Errorf("node kind %q not allowed", redact.Truncate(n.Kind, 40))
		}
		byKind[label] = append(byKind[label], map[string]any{"key": n.Key, "kind": n.Kind, "type": n.Type, "name": n.Name, "classification": n.Classification})
	}
	for label, rows := range byKind {
		q := `UNWIND $rows AS r MERGE (n:Node {snapshot_id: $snap, key: r.key}) SET n:` + label + `, n.kind = r.kind, n.type = r.type, n.name = r.name, n.classification = r.classification`
		if err := p.batches(ctx, q, snap, rows); err != nil {
			return err
		}
	}
	byRel := map[string][]map[string]any{}
	for _, r := range g.Relations {
		if !relTypes[r.Kind] {
			return fmt.Errorf("relation kind %q not allowed", redact.Truncate(r.Kind, 40))
		}
		if _, ok := g.Nodes[r.From]; !ok {
			continue
		}
		if _, ok := g.Nodes[r.To]; !ok {
			continue
		}
		byRel[r.Kind] = append(byRel[r.Kind], map[string]any{"from": r.From, "to": r.To, "state": string(r.State), "evidence_ref": r.EvidenceRef, "observed_at": r.ObservedAt.UTC().Format(time.RFC3339)})
	}
	expectedRels := 0
	for kind, rows := range byRel {
		expectedRels += len(rows)
		q := `UNWIND $rows AS r MATCH (a:Node {snapshot_id: $snap, key: r.from}) MATCH (b:Node {snapshot_id: $snap, key: r.to})
			MERGE (a)-[x:` + kind + ` {snapshot_id: $snap}]->(b) SET x.state = r.state, x.evidence_ref = r.evidence_ref, x.observed_at = r.observed_at`
		if err := p.batches(ctx, q, snap, rows); err != nil {
			return err
		}
	}
	res, err := neo4j.ExecuteQuery(ctx, p.Driver, `MATCH (n:Node {snapshot_id: $snap}) WITH count(n) AS nodes
		OPTIONAL MATCH (:Node {snapshot_id: $snap})-[r {snapshot_id: $snap}]->(:Node {snapshot_id: $snap}) RETURN nodes, count(r) AS rels`,
		map[string]any{"snap": snap}, neo4j.EagerResultTransformer, neo4j.ExecuteQueryWithDatabase(p.Database))
	if err != nil {
		return err
	}
	if len(res.Records) != 1 {
		return errors.New("count verification returned no row")
	}
	nodes, _ := res.Records[0].Get("nodes")
	rels, _ := res.Records[0].Get("rels")
	if toInt(nodes) != len(g.Nodes) || toInt(rels) != expectedRels {
		return fmt.Errorf("projection count mismatch: nodes %v/%d relations %v/%d", nodes, len(g.Nodes), rels, expectedRels)
	}
	_, err = neo4j.ExecuteQuery(ctx, p.Driver, `MERGE (p:Projection {snapshot_id: $snap}) SET p.state = 'READY', p.nodes = $n, p.relations = $r, p.version = coalesce(p.version, 0) + 1`,
		map[string]any{"snap": snap, "n": len(g.Nodes), "r": expectedRels}, neo4j.EagerResultTransformer, neo4j.ExecuteQueryWithDatabase(p.Database))
	return err
}

func (p *Neo4jProjector) batches(ctx context.Context, q, snap string, rows []map[string]any) error {
	for i := 0; i < len(rows); i += p.BatchSize {
		end := min(i+p.BatchSize, len(rows))
		batch := make([]any, 0, end-i)
		for _, r := range rows[i:end] {
			batch = append(batch, r)
		}
		if _, err := neo4j.ExecuteQuery(ctx, p.Driver, q, map[string]any{"snap": snap, "rows": batch}, neo4j.EagerResultTransformer, neo4j.ExecuteQueryWithDatabase(p.Database)); err != nil {
			return err
		}
	}
	return nil
}

// Ready reports whether the projection of a snapshot is marked READY.
func (p *Neo4jProjector) Ready(ctx context.Context, snap string) (bool, error) {
	res, err := neo4j.ExecuteQuery(ctx, p.Driver, `MATCH (p:Projection {snapshot_id: $snap}) RETURN p.state AS state`, map[string]any{"snap": snap},
		neo4j.EagerResultTransformer, neo4j.ExecuteQueryWithDatabase(p.Database))
	if err != nil || len(res.Records) == 0 {
		return false, err
	}
	st, _ := res.Records[0].Get("state")
	return st == "READY", nil
}

// Delete removes a snapshot projection (retention / rebuild).
func (p *Neo4jProjector) Delete(ctx context.Context, snap string) error {
	_, err := neo4j.ExecuteQuery(ctx, p.Driver, `MATCH (n {snapshot_id: $snap}) DETACH DELETE n`, map[string]any{"snap": snap},
		neo4j.EagerResultTransformer, neo4j.ExecuteQueryWithDatabase(p.Database))
	return err
}

func toInt(v any) int {
	switch t := v.(type) {
	case int64:
		return int(t)
	case int:
		return t
	}
	return -1
}
