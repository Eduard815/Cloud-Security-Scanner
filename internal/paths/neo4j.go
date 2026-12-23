package paths

import (
	"context"
	"fmt"
	"strings"

	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
	"github.com/neo4j/neo4j-go-driver/v5/neo4j/dbtype"

	"cloud-security-scanner/internal/domain"
	"cloud-security-scanner/internal/graph"
	"cloud-security-scanner/internal/score"
)

// Neo4jAnalyzer runs the Annex A3 query on a READY projection. The hop bound
// is a validated integer (Cypher does not accept it as a parameter); every other
// value is a parameter.
type Neo4jAnalyzer struct {
	Driver   neo4j.DriverWithContext
	Database string
}

// Find implements PathAnalyzer.Find for Neo4j.
func (a *Neo4jAnalyzer) Find(ctx context.Context, snapshotID string, q Query, priorities map[string]domain.ScoreRange) (Outcome, error) {
	def := DefaultQuery()
	if q.MaxHops <= 0 || q.MaxHops > 5 {
		q.MaxHops = def.MaxHops
	}
	if q.MaxPaths <= 0 {
		q.MaxPaths = def.MaxPaths
	}
	if q.Deadline <= 0 {
		q.Deadline = def.Deadline
	}
	ctx, cancel := context.WithTimeout(ctx, q.Deadline)
	defer cancel()
	ready, err := (&graph.Neo4jProjector{Driver: a.Driver, Database: a.Database}).Ready(ctx, snapshotID)
	if err != nil {
		return Outcome{}, err
	}
	if !ready {
		return Outcome{}, ErrNotReady
	}
	cypher := fmt.Sprintf(`MATCH p = (src:ExternalExposure {snapshot_id: $snapshot})-[*1..%d]->(dst:Resource {snapshot_id: $snapshot, classification: 'sensitive'})
WHERE all(r IN relationships(p) WHERE type(r) IN $allowed_rel_types AND r.snapshot_id = $snapshot)
  AND ($destination = '' OR dst.key = $destination)
WITH p, [r IN relationships(p) | r.state] AS states
RETURN [n IN nodes(p) | n.key] AS keys, [r IN relationships(p) | type(r)] AS kinds, states,
       [r IN relationships(p) | r.evidence_ref] AS evidence,
       CASE WHEN 'UNKNOWN' IN states THEN 'LOW' WHEN 'INFERRED' IN states THEN 'MEDIUM' ELSE 'HIGH' END AS confidence,
       length(p) AS hops
ORDER BY hops
LIMIT $max_paths`, q.MaxHops)
	res, err := neo4j.ExecuteQuery(ctx, a.Driver, cypher, map[string]any{
		"snapshot": snapshotID, "allowed_rel_types": graph.PathKinds, "destination": q.Destination, "max_paths": q.MaxPaths + 1,
	}, neo4j.EagerResultTransformer, neo4j.ExecuteQueryWithDatabase(a.Database), neo4j.ExecuteQueryWithReadersRouting())
	out := Outcome{Paths: []Path{}, ChokePoints: []ChokePoint{}}
	if err != nil {
		if ctx.Err() != nil {
			out.Truncated, out.TruncateReason = true, "deadline"
			return out, nil
		}
		return Outcome{}, err
	}
	for _, rec := range res.Records {
		keys := strs(rec, "keys")
		if hasRepeat(keys) {
			continue // simple paths only, as in the in-memory analyzer
		}
		kinds := strs(rec, "kinds")
		ev := strs(rec, "evidence")
		var states []domain.RelationState
		for _, s := range strs(rec, "states") {
			states = append(states, domain.RelationState(s))
		}
		p := Path{NodeKeys: keys, RelationKinds: kinds, States: states, Destination: keys[len(keys)-1], Disclaimer: Disclaimer}
		inferred := 0
		maxF := domain.ScoreRange{}
		for i := range kinds {
			p.Steps = append(p.Steps, Step{From: keys[i], To: keys[i+1], Kind: kinds[i], State: states[i], EvidenceRef: at(ev, i)})
			if states[i] == domain.RelInferred {
				inferred++
			}
		}
		for _, n := range keys {
			if r, ok := priorities[n]; ok {
				maxF = score.MaxRange(maxF, r)
			}
		}
		p.Confidence = Confidence(kinds, states)
		p.Priority = score.Path(maxF, true, inferred)
		p.ID = domain.HashBytes([]byte(strings.Join(keys, "\x1f") + "\x1e" + strings.Join(kinds, "\x1f")))[:16]
		if q.MinConfidence != "" && p.Confidence.Rank() < q.MinConfidence.Rank() {
			continue
		}
		if q.Through != "" && !contains(keys, q.Through) {
			continue
		}
		out.Paths = append(out.Paths, p)
	}
	if len(res.Records) > q.MaxPaths {
		out.Truncated, out.TruncateReason = true, "max_paths"
		if len(out.Paths) > q.MaxPaths {
			out.Paths = out.Paths[:q.MaxPaths]
		}
	}
	sortPaths(out.Paths)
	out.ChokePoints = ChokePoints(out.Paths)
	return out, nil
}

func sortPaths(ps []Path) {
	for i := 1; i < len(ps); i++ {
		for j := i; j > 0 && less(ps[j], ps[j-1]); j-- {
			ps[j], ps[j-1] = ps[j-1], ps[j]
		}
	}
}

func less(a, b Path) bool {
	if a.Priority.Max != b.Priority.Max {
		return a.Priority.Max > b.Priority.Max
	}
	if a.Priority.Min != b.Priority.Min {
		return a.Priority.Min > b.Priority.Min
	}
	if len(a.NodeKeys) != len(b.NodeKeys) {
		return len(a.NodeKeys) < len(b.NodeKeys)
	}
	return a.ID < b.ID
}

func strs(rec *neo4j.Record, k string) []string {
	v, _ := rec.Get(k)
	list, _ := v.([]any)
	out := make([]string, 0, len(list))
	for _, x := range list {
		switch t := x.(type) {
		case string:
			out = append(out, t)
		case dbtype.Node:
			out = append(out, fmt.Sprint(t.Props["key"]))
		default:
			out = append(out, fmt.Sprint(t))
		}
	}
	return out
}

func at(l []string, i int) string {
	if i < len(l) {
		return l[i]
	}
	return ""
}

func hasRepeat(keys []string) bool {
	seen := map[string]bool{}
	for _, k := range keys {
		if seen[k] {
			return true
		}
		seen[k] = true
	}
	return false
}
