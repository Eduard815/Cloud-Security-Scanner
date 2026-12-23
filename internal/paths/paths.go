// Package paths finds potential paths from the ExternalExposure node to resources
// classified sensitive, using only EXPOSED_TO, RUNS_AS, MAY_ASSUME and
// POLICY_GRANTS. A potential path is a defensive indicator built from
// configuration evidence; it is never effective access or demonstrated
// exploitability, and it carries no attack steps.
package paths

import (
	"context"
	"errors"
	"sort"
	"strings"
	"time"

	"cloud-security-scanner/internal/domain"
	"cloud-security-scanner/internal/graph"
	"cloud-security-scanner/internal/score"
)

// Disclaimer is attached to every path response.
const Disclaimer = "Potential path derived from configuration evidence; not effective access and not demonstrated exploitability."

// Query bounds one search (SPEC §9 limits, configurable).
type Query struct {
	MaxHops       int               `json:"max_hops"`
	MaxVisited    int               `json:"max_visited"`
	Deadline      time.Duration     `json:"-"`
	MaxPaths      int               `json:"max_paths"`
	Destination   string            `json:"destination,omitempty"`
	MinConfidence domain.Confidence `json:"min_confidence,omitempty"`
	Through       string            `json:"through,omitempty"` // only paths passing through this node
}

// DefaultQuery: 5 relations, 200 visited nodes, 3 s.
func DefaultQuery() Query {
	return Query{MaxHops: 5, MaxVisited: 200, Deadline: 3 * time.Second, MaxPaths: 1000}
}

// Step is one relation of a path with its evidence.
type Step struct {
	From        string               `json:"from"`
	To          string               `json:"to"`
	Kind        string               `json:"kind"`
	State       domain.RelationState `json:"state"`
	EvidenceRef string               `json:"evidence_ref"`
}

// Path is a potential path.
type Path struct {
	ID            string                 `json:"path_id"`
	NodeKeys      []string               `json:"node_keys"`
	RelationKinds []string               `json:"relation_kinds"`
	States        []domain.RelationState `json:"states"`
	Steps         []Step                 `json:"steps"`
	Confidence    domain.Confidence      `json:"confidence"`
	Priority      domain.ScoreRange      `json:"priority"`
	Destination   string                 `json:"destination"`
	Disclaimer    string                 `json:"disclaimer"`
}

// ChokePoint is an interior node and the number of paths that cross it.
type ChokePoint struct {
	NodeKey  string   `json:"node_key"`
	PathsCut int      `json:"paths_cut"`
	PathIDs  []string `json:"path_ids"`
}

// Outcome of a search.
type Outcome struct {
	Paths          []Path       `json:"paths"`
	ChokePoints    []ChokePoint `json:"choke_points"`
	Truncated      bool         `json:"truncated"`
	TruncateReason string       `json:"truncate_reason,omitempty"`
	Visited        int          `json:"visited"`
}

// ErrNotReady is returned when the projection is not READY.
var ErrNotReady = errors.New("graph projection not ready")

// Confidence: all OBSERVED -> HIGH; any INFERRED -> MEDIUM; any UNKNOWN -> LOW.
// A path through IAM relations never exceeds MEDIUM.
func Confidence(kinds []string, states []domain.RelationState) domain.Confidence {
	c := domain.ConfidenceHigh
	for _, s := range states {
		switch s {
		case domain.RelUnknown:
			return domain.ConfidenceLow
		case domain.RelInferred:
			c = domain.ConfidenceMedium
		}
	}
	for _, k := range kinds {
		if (k == graph.RelMayAssume || k == graph.RelPolicyGrants) && c == domain.ConfidenceHigh {
			c = domain.ConfidenceMedium
		}
	}
	return c
}

// Find enumerates potential paths in g. priorities maps a node key to the highest
// finding priority on it (may be nil).
func Find(ctx context.Context, g *graph.Graph, q Query, priorities map[string]domain.ScoreRange) (Outcome, error) {
	def := DefaultQuery()
	if q.MaxHops <= 0 {
		q.MaxHops = def.MaxHops
	}
	if q.MaxVisited <= 0 {
		q.MaxVisited = def.MaxVisited
	}
	if q.Deadline <= 0 {
		q.Deadline = def.Deadline
	}
	if q.MaxPaths <= 0 {
		q.MaxPaths = def.MaxPaths
	}
	ctx, cancel := context.WithTimeout(ctx, q.Deadline)
	defer cancel()

	dest := map[string]bool{}
	for k, n := range g.Nodes {
		if n.Classification == "sensitive" && n.Kind != graph.KindDataClassification && (q.Destination == "" || q.Destination == k) {
			dest[k] = true
		}
	}
	out := Outcome{Paths: []Path{}, ChokePoints: []ChokePoint{}}
	if len(dest) == 0 {
		return out, nil
	}
	dist := reverseDistances(g, dest, q.MaxHops)
	if _, ok := dist[graph.ExternalKey]; !ok {
		return out, nil
	}
	s := &search{g: g, q: q, dest: dest, dist: dist, ctx: ctx, onPath: map[string]bool{graph.ExternalKey: true}, prio: priorities}
	s.dfs(graph.ExternalKey, []string{graph.ExternalKey}, nil)
	out.Visited = s.visited
	out.Truncated = s.truncated != ""
	out.TruncateReason = s.truncated
	sort.SliceStable(s.found, func(i, j int) bool {
		a, b := s.found[i], s.found[j]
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
	})
	for _, p := range s.found {
		if q.MinConfidence != "" && p.Confidence.Rank() < q.MinConfidence.Rank() {
			continue
		}
		if q.Through != "" && !contains(p.NodeKeys, q.Through) {
			continue
		}
		out.Paths = append(out.Paths, p)
	}
	out.ChokePoints = ChokePoints(out.Paths)
	return out, nil
}

// reverseDistances: minimal number of path relations from each node to a destination.
func reverseDistances(g *graph.Graph, dest map[string]bool, maxHops int) map[string]int {
	dist := map[string]int{}
	var queue []string
	keys := make([]string, 0, len(dest))
	for k := range dest {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		dist[k] = 0
		queue = append(queue, k)
	}
	for len(queue) > 0 {
		k := queue[0]
		queue = queue[1:]
		if dist[k] >= maxHops {
			continue
		}
		for _, r := range g.In(k) {
			if !graph.IsPathKind(r.Kind) {
				continue
			}
			if _, exists := g.Nodes[r.From]; !exists {
				continue // relation from a node missing in the snapshot: inventory gap
			}
			if _, seen := dist[r.From]; !seen {
				dist[r.From] = dist[k] + 1
				queue = append(queue, r.From)
			}
		}
	}
	return dist
}

type search struct {
	g         *graph.Graph
	q         Query
	dest      map[string]bool
	dist      map[string]int
	ctx       context.Context
	onPath    map[string]bool
	visited   int
	truncated string
	found     []Path
	prio      map[string]domain.ScoreRange
}

func (s *search) dfs(node string, nodes []string, steps []Step) {
	if s.truncated != "" {
		return
	}
	if s.ctx.Err() != nil {
		s.truncated = "deadline"
		return
	}
	s.visited++
	if s.visited > s.q.MaxVisited {
		s.truncated = "max_visited"
		return
	}
	if s.dest[node] && len(steps) > 0 {
		if len(s.found) >= s.q.MaxPaths {
			s.truncated = "max_paths"
			return
		}
		s.found = append(s.found, s.makePath(nodes, steps))
	}
	depth := len(steps)
	if depth >= s.q.MaxHops {
		return
	}
	for _, r := range s.g.Out(node) {
		if !graph.IsPathKind(r.Kind) || s.onPath[r.To] {
			continue
		}
		if _, exists := s.g.Nodes[r.To]; !exists {
			continue
		}
		d, reach := s.dist[r.To]
		if !reach || d > s.q.MaxHops-depth-1 {
			continue
		}
		s.onPath[r.To] = true
		s.dfs(r.To, append(append([]string(nil), nodes...), r.To),
			append(append([]Step(nil), steps...), Step{From: r.From, To: r.To, Kind: r.Kind, State: r.State, EvidenceRef: r.EvidenceRef}))
		delete(s.onPath, r.To)
		if s.truncated != "" {
			return
		}
	}
}

func (s *search) makePath(nodes []string, steps []Step) Path {
	p := Path{NodeKeys: nodes, Steps: steps, Destination: nodes[len(nodes)-1], Disclaimer: Disclaimer}
	inferred := 0
	maxF := domain.ScoreRange{}
	for _, st := range steps {
		p.RelationKinds = append(p.RelationKinds, st.Kind)
		p.States = append(p.States, st.State)
		if st.State == domain.RelInferred {
			inferred++
		}
	}
	for _, n := range nodes {
		if r, ok := s.prio[n]; ok {
			maxF = score.MaxRange(maxF, r)
		}
	}
	p.Confidence = Confidence(p.RelationKinds, p.States)
	p.Priority = score.Path(maxF, true, inferred)
	p.ID = domain.HashBytes([]byte(strings.Join(nodes, "\x1f") + "\x1e" + strings.Join(p.RelationKinds, "\x1f")))[:16]
	return p
}

// ChokePoints ranks interior nodes by the number of paths they cut.
func ChokePoints(ps []Path) []ChokePoint {
	counts := map[string][]string{}
	for _, p := range ps {
		seen := map[string]bool{}
		for _, n := range p.NodeKeys[1 : len(p.NodeKeys)-1] {
			if !seen[n] {
				seen[n] = true
				counts[n] = append(counts[n], p.ID)
			}
		}
	}
	out := make([]ChokePoint, 0, len(counts))
	for k, ids := range counts {
		sort.Strings(ids)
		out = append(out, ChokePoint{NodeKey: k, PathsCut: len(ids), PathIDs: ids})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].PathsCut != out[j].PathsCut {
			return out[i].PathsCut > out[j].PathsCut
		}
		return out[i].NodeKey < out[j].NodeKey
	})
	return out
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
