package store

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"cloud-security-scanner/internal/domain"
	"cloud-security-scanner/internal/graph"
	"cloud-security-scanner/internal/paths"
)

// CreateScan inserts a scan and its job atomically. A repeated idempotency key
// with the same request returns the existing scan (created=false); with a
// different request it is a conflict.
func (s *PG) CreateScan(ctx context.Context, sc Scan) (Scan, bool, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return Scan{}, false, err
	}
	defer func() { _ = tx.Rollback(ctx) }() // no-op after Commit
	var existing, reqHash string
	err = tx.QueryRow(ctx, `SELECT id, request_hash FROM scans WHERE workspace_id=$1 AND idempotency_key=$2`, sc.WorkspaceID, sc.IdempotencyKey).Scan(&existing, &reqHash)
	if err == nil {
		if reqHash != sc.RequestHash {
			return Scan{}, false, ErrIdempotencyReuse
		}
		got, err := s.GetScan(ctx, sc.WorkspaceID, existing)
		return got, false, err
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return Scan{}, false, wrap("create scan", err)
	}
	sc.ID = NewID()
	sc.Status = domain.ScanQueued
	sc.Phase = string(domain.ScanQueued)
	var importID any
	if sc.ImportID != "" {
		importID = sc.ImportID
	}
	if _, err := tx.Exec(ctx, `INSERT INTO scans (id, workspace_id, source_id, import_id, status, phase, scope, scope_hash, request_hash, idempotency_key)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, sc.ID, sc.WorkspaceID, sc.SourceID, importID, sc.Status, sc.Phase, []byte(sc.Scope), sc.ScopeHash, sc.RequestHash, sc.IdempotencyKey); err != nil {
		if isUnique(err) {
			return Scan{}, false, ErrConflict
		}
		return Scan{}, false, wrap("insert scan", err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO jobs (id, workspace_id, kind, ref_id, source_id, state, deadline_s) VALUES ($1,$2,'scan',$3,$4,'queued',600)`,
		NewID(), sc.WorkspaceID, sc.ID, sc.SourceID); err != nil {
		if isUnique(err) {
			return Scan{}, false, ErrSourceBusy
		}
		return Scan{}, false, wrap("enqueue scan", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return Scan{}, false, err
	}
	got, err := s.GetScan(ctx, sc.WorkspaceID, sc.ID)
	return got, true, err
}

const scanCols = `id, workspace_id, source_id, COALESCE(import_id::text,''), status, phase, scope, scope_hash, request_hash, policy_version,
	idempotency_key, cancel_requested, error_code, error_message, COALESCE(snapshot_id::text,''), graph_state, counts, created_at, started_at, finished_at`

func scanRow(row pgx.Row) (Scan, error) {
	var sc Scan
	var status, gs string
	err := row.Scan(&sc.ID, &sc.WorkspaceID, &sc.SourceID, &sc.ImportID, &status, &sc.Phase, &sc.Scope, &sc.ScopeHash, &sc.RequestHash, &sc.PolicyVersion,
		&sc.IdempotencyKey, &sc.CancelRequested, &sc.ErrorCode, &sc.ErrorMessage, &sc.SnapshotID, &gs, &sc.Counts, &sc.CreatedAt, &sc.StartedAt, &sc.FinishedAt)
	sc.Status = statusOf(status)
	sc.GraphState = domain.GraphState(gs)
	return sc, err
}

// GetScan reads a scan with its coverage.
func (s *PG) GetScan(ctx context.Context, ws, id string) (Scan, error) {
	sc, err := scanRow(s.pool.QueryRow(ctx, `SELECT `+scanCols+` FROM scans WHERE workspace_id=$1 AND id=$2`, ws, id))
	if err != nil {
		return Scan{}, wrap("get scan", notFound(err))
	}
	sc.Coverage, err = s.coverage(ctx, sc.ID)
	return sc, err
}

func (s *PG) coverage(ctx context.Context, scanID string) (domain.Coverage, error) {
	rows, err := s.pool.Query(ctx, `SELECT collector, region, status, pages, count, error_code, detail, required FROM coverage WHERE scan_id=$1 ORDER BY collector, region`, scanID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := domain.Coverage{}
	for rows.Next() {
		var e domain.CoverageEntry
		var st string
		if err := rows.Scan(&e.Collector, &e.Region, &st, &e.Pages, &e.Count, &e.ErrorCode, &e.Detail, &e.Required); err != nil {
			return nil, err
		}
		e.Status = domain.CoverageStatus(st)
		out = append(out, e)
	}
	return out, rows.Err()
}

// ListScans pages scans newest first.
func (s *PG) ListScans(ctx context.Context, ws, cur string, limit int) (Page[Scan], error) {
	c, err := decodeCursor(cur)
	if err != nil {
		return Page[Scan]{}, err
	}
	limit = clampLimit(limit)
	var rows pgx.Rows
	if cur == "" {
		rows, err = s.pool.Query(ctx, `SELECT `+scanCols+` FROM scans WHERE workspace_id=$1 ORDER BY created_at DESC, id DESC LIMIT $2`, ws, limit+1)
	} else {
		rows, err = s.pool.Query(ctx, `SELECT `+scanCols+` FROM scans WHERE workspace_id=$1 AND (created_at, id) < ($2, $3::uuid) ORDER BY created_at DESC, id DESC LIMIT $4`, ws, c.T, c.S, limit+1)
	}
	if err != nil {
		return Page[Scan]{}, wrap("list scans", err)
	}
	defer rows.Close()
	p := Page[Scan]{Items: []Scan{}}
	for rows.Next() {
		sc, err := scanRow(rows)
		if err != nil {
			return p, err
		}
		p.Items = append(p.Items, sc)
	}
	if err := rows.Err(); err != nil {
		return p, wrap("list scans", err)
	}
	rows.Close()
	if len(p.Items) > limit {
		last := p.Items[limit-1]
		p.Items = p.Items[:limit]
		p.NextCursor = encodeCursor(cursor{S: last.ID, T: last.CreatedAt})
	}
	// Coverage is part of every scan in the contract (never null): one query for the page.
	idx := make(map[string]int, len(p.Items))
	ids := make([]string, len(p.Items))
	for i := range p.Items {
		p.Items[i].Coverage = domain.Coverage{}
		idx[p.Items[i].ID], ids[i] = i, p.Items[i].ID
	}
	if len(ids) == 0 {
		return p, nil
	}
	crows, err := s.pool.Query(ctx, `SELECT scan_id::text, collector, region, status, pages, count, error_code, detail, required
		FROM coverage WHERE scan_id = ANY($1::uuid[]) ORDER BY collector, region`, ids)
	if err != nil {
		return p, wrap("list scans coverage", err)
	}
	defer crows.Close()
	for crows.Next() {
		var scanID, st string
		var e domain.CoverageEntry
		if err := crows.Scan(&scanID, &e.Collector, &e.Region, &st, &e.Pages, &e.Count, &e.ErrorCode, &e.Detail, &e.Required); err != nil {
			return p, wrap("list scans coverage", err)
		}
		e.Status = domain.CoverageStatus(st)
		if i, ok := idx[scanID]; ok {
			p.Items[i].Coverage = append(p.Items[i].Coverage, e)
		}
	}
	return p, wrap("list scans coverage", crows.Err())
}

// RequestCancel flags a scan for cancellation (idempotent). Queued jobs are cancelled immediately.
func (s *PG) RequestCancel(ctx context.Context, ws, id string) (Scan, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return Scan{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }() // no-op after Commit
	var status string
	if err := tx.QueryRow(ctx, `SELECT status FROM scans WHERE workspace_id=$1 AND id=$2 FOR UPDATE`, ws, id).Scan(&status); err != nil {
		return Scan{}, wrap("cancel", notFound(err))
	}
	if !domain.ScanStatus(status).Terminal() {
		if _, err := tx.Exec(ctx, `UPDATE scans SET cancel_requested=true WHERE id=$1`, id); err != nil {
			return Scan{}, err
		}
		tag, err := tx.Exec(ctx, `UPDATE jobs SET state='cancelled', updated_at=now() WHERE kind='scan' AND ref_id=$1 AND state='queued'`, id)
		if err != nil {
			return Scan{}, err
		}
		if tag.RowsAffected() > 0 {
			if _, err := tx.Exec(ctx, `UPDATE scans SET status='CANCELLED', phase='CANCELLED', finished_at=now() WHERE id=$1`, id); err != nil {
				return Scan{}, err
			}
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return Scan{}, err
	}
	return s.GetScan(ctx, ws, id)
}

// ResourceRow is a resource as served by the API.
type ResourceRow struct {
	Key         string          `json:"resource_key"`
	Type        string          `json:"type"`
	Region      string          `json:"region"`
	Name        string          `json:"name"`
	Provider    string          `json:"provider"`
	Attributes  json.RawMessage `json:"attributes"`
	FieldStates json.RawMessage `json:"field_states"`
	Tags        json.RawMessage `json:"tags"`
	Derived     json.RawMessage `json:"derived_fields"`
	Provenance  json.RawMessage `json:"provenance"`
	Terraform   json.RawMessage `json:"terraform,omitempty"`
	ObservedAt  time.Time       `json:"observed_at"`
	Hash        string          `json:"hash"`
}

// ResourceFilter for listing.
type ResourceFilter struct {
	Type, Region, Query string
}

// ListResources pages resources of a published snapshot.
func (s *PG) ListResources(ctx context.Context, ws, scanID string, f ResourceFilter, cur string, limit int) (Page[ResourceRow], error) {
	snap, err := s.publishedSnapshot(ctx, ws, scanID)
	if err != nil {
		return Page[ResourceRow]{}, err
	}
	c, err := decodeCursor(cur)
	if err != nil {
		return Page[ResourceRow]{}, err
	}
	limit = clampLimit(limit)
	rows, err := s.pool.Query(ctx, `SELECT resource_key, type, region, name, provider, safe_attributes, field_states, tags, derived_fields, provenance, terraform, observed_at, hash
		FROM resources WHERE snapshot_id=$1 AND ($2='' OR type=$2) AND ($3='' OR region=$3) AND ($4='' OR resource_key ILIKE '%'||$4||'%' OR name ILIKE '%'||$4||'%')
		AND resource_key > $5 ORDER BY resource_key LIMIT $6`, snap, f.Type, f.Region, escapeLike(f.Query), c.S, limit+1)
	if err != nil {
		return Page[ResourceRow]{}, wrap("list resources", err)
	}
	defer rows.Close()
	p := Page[ResourceRow]{Items: []ResourceRow{}}
	for rows.Next() {
		var r ResourceRow
		if err := rows.Scan(&r.Key, &r.Type, &r.Region, &r.Name, &r.Provider, &r.Attributes, &r.FieldStates, &r.Tags, &r.Derived, &r.Provenance, &r.Terraform, &r.ObservedAt, &r.Hash); err != nil {
			return p, err
		}
		p.Items = append(p.Items, r)
	}
	if len(p.Items) > limit {
		p.Items = p.Items[:limit]
		p.NextCursor = encodeCursor(cursor{S: p.Items[limit-1].Key})
	}
	return p, rows.Err()
}

func escapeLike(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(s)
}

// publishedSnapshot returns the snapshot id of a scan only if it is published.
func (s *PG) publishedSnapshot(ctx context.Context, ws, scanID string) (string, error) {
	var snap string
	err := s.pool.QueryRow(ctx, `SELECT s.id FROM scans sc JOIN snapshots s ON s.id = sc.snapshot_id WHERE sc.workspace_id=$1 AND sc.id=$2 AND s.state='PUBLISHED'`, ws, scanID).Scan(&snap)
	return snap, wrap("snapshot", notFound(err))
}

// FindingFilter for listing.
type FindingFilter struct {
	Severity  string
	Lifecycle string // status filter: NEW | PERSISTING | RESOLVED | NOT_REASSESSED | active
	PolicyID  string
}

const findingCols = `id, fingerprint, resource_key, resource_type, resource_name, policy_id, policy_version, title, severity, priority, confidence, lifecycle,
	reason_code, evidence, remediation_template_id, recommendation, first_seen, last_seen, priority_max`

// qualified prefixes every column of a comma-separated list with alias (for joins).
func qualified(cols, alias string) string {
	parts := strings.Split(cols, ",")
	for i, c := range parts {
		parts[i] = alias + "." + strings.TrimSpace(c)
	}
	return strings.Join(parts, ", ")
}

func findingRow(row pgx.Row) (domain.Finding, int, error) {
	var f domain.Finding
	var prio, ev []byte
	var sev, conf, life string
	var pmax int
	err := row.Scan(&f.ID, &f.Fingerprint, &f.ResourceKey, &f.ResourceType, &f.ResourceName, &f.PolicyID, &f.PolicyVersion, &f.Title, &sev, &prio, &conf, &life,
		&f.ReasonCode, &ev, &f.RemediationTemplateID, &f.Recommendation, &f.FirstSeen, &f.LastSeen, &pmax)
	if err != nil {
		return f, 0, err
	}
	f.Severity, f.Confidence, f.Lifecycle = domain.Severity(sev), domain.Confidence(conf), domain.Lifecycle(life)
	_ = json.Unmarshal(prio, &f.Priority)
	_ = json.Unmarshal(ev, &f.Evidence)
	return f, pmax, nil
}

// ListFindings pages findings ordered by priority (stable cursor).
func (s *PG) ListFindings(ctx context.Context, ws, scanID string, f FindingFilter, cur string, limit int) (Page[domain.Finding], error) {
	snap, err := s.publishedSnapshot(ctx, ws, scanID)
	if err != nil {
		return Page[domain.Finding]{}, err
	}
	c, err := decodeCursor(cur)
	if err != nil {
		return Page[domain.Finding]{}, err
	}
	limit = clampLimit(limit)
	life := f.Lifecycle
	activeOnly := life == "active"
	if activeOnly {
		life = ""
	}
	q := `SELECT ` + findingCols + ` FROM findings WHERE snapshot_id=$1 AND ($2='' OR severity=$2) AND ($3='' OR lifecycle=$3) AND ($4='' OR policy_id=$4)
		AND (NOT $5 OR lifecycle <> 'RESOLVED')`
	args := []any{snap, f.Severity, life, f.PolicyID, activeOnly}
	if cur != "" {
		q += ` AND (priority_max < $6 OR (priority_max = $6 AND id > $7::uuid))`
		args = append(args, c.N, c.S)
	}
	q += ` ORDER BY priority_max DESC, id LIMIT ` + itoa(limit+1)
	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return Page[domain.Finding]{}, wrap("list findings", err)
	}
	defer rows.Close()
	p := Page[domain.Finding]{Items: []domain.Finding{}}
	var maxes []int
	for rows.Next() {
		fd, pm, err := findingRow(rows)
		if err != nil {
			return p, err
		}
		p.Items = append(p.Items, fd)
		maxes = append(maxes, pm)
	}
	if len(p.Items) > limit {
		p.Items = p.Items[:limit]
		p.NextCursor = encodeCursor(cursor{S: p.Items[limit-1].ID, N: maxes[limit-1]})
	}
	return p, rows.Err()
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

// FindingWithScope is a finding plus the snapshot it belongs to.
type FindingWithScope struct {
	Finding    domain.Finding
	SnapshotID string
	ScanID     string
	Provider   string
	Terraform  json.RawMessage
	Tags       map[string]string
}

// GetFinding reads one finding of the workspace.
func (s *PG) GetFinding(ctx context.Context, ws, id string) (FindingWithScope, error) {
	var out FindingWithScope
	row := s.pool.QueryRow(ctx, `SELECT `+qualified(findingCols, "f")+`, f.snapshot_id, sn.scan_id, sn.provider FROM findings f JOIN snapshots sn ON sn.id=f.snapshot_id WHERE f.workspace_id=$1 AND f.id=$2`, ws, id)
	var pmax int
	var f domain.Finding
	var prio, ev []byte
	var sev, conf, life string
	err := row.Scan(&f.ID, &f.Fingerprint, &f.ResourceKey, &f.ResourceType, &f.ResourceName, &f.PolicyID, &f.PolicyVersion, &f.Title, &sev, &prio, &conf, &life,
		&f.ReasonCode, &ev, &f.RemediationTemplateID, &f.Recommendation, &f.FirstSeen, &f.LastSeen, &pmax, &out.SnapshotID, &out.ScanID, &out.Provider)
	if err != nil {
		return out, wrap("get finding", notFound(err))
	}
	f.Severity, f.Confidence, f.Lifecycle = domain.Severity(sev), domain.Confidence(conf), domain.Lifecycle(life)
	_ = json.Unmarshal(prio, &f.Priority)
	_ = json.Unmarshal(ev, &f.Evidence)
	out.Finding = f
	var tags []byte
	_ = s.pool.QueryRow(ctx, `SELECT terraform, tags FROM resources WHERE snapshot_id=$1 AND resource_key=$2`, out.SnapshotID, f.ResourceKey).Scan(&out.Terraform, &tags)
	_ = json.Unmarshal(tags, &out.Tags)
	return out, nil
}

// GraphView is a bounded subgraph.
type GraphView struct {
	State     domain.GraphState `json:"graph_state"`
	Nodes     []graph.Node      `json:"nodes"`
	Relations []domain.Relation `json:"relations"`
	Truncated bool              `json:"truncated"`
}

// LoadGraph rebuilds the stored projection of a snapshot.
func (s *PG) LoadGraph(ctx context.Context, snapshotID string) (*graph.Graph, error) {
	nodes := []graph.Node{}
	rows, err := s.pool.Query(ctx, `SELECT key, kind, type, name, classification FROM graph_nodes WHERE snapshot_id=$1`, snapshotID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var n graph.Node
		if err := rows.Scan(&n.Key, &n.Kind, &n.Type, &n.Name, &n.Classification); err != nil {
			rows.Close()
			return nil, err
		}
		nodes = append(nodes, n)
	}
	rows.Close()
	rels := []domain.Relation{}
	rows, err = s.pool.Query(ctx, `SELECT from_key, to_key, kind, state, evidence_ref, observed_at FROM relations WHERE snapshot_id=$1`, snapshotID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var r domain.Relation
		var st string
		if err := rows.Scan(&r.From, &r.To, &r.Kind, &st, &r.EvidenceRef, &r.ObservedAt); err != nil {
			return nil, err
		}
		r.State = domain.RelationState(st)
		rels = append(rels, r)
	}
	return graph.FromParts(snapshotID, nodes, rels), rows.Err()
}

// Graph returns a bounded subgraph of a scan.
func (s *PG) Graph(ctx context.Context, ws, scanID, center string, maxNodes int) (GraphView, error) {
	snap, err := s.publishedSnapshot(ctx, ws, scanID)
	if err != nil {
		return GraphView{}, err
	}
	g, err := s.LoadGraph(ctx, snap)
	if err != nil {
		return GraphView{}, wrap("graph", err)
	}
	v := GraphView{State: s.graphState(ctx, snap)}
	v.Nodes, v.Relations, v.Truncated = g.Subgraph(center, maxNodes)
	if v.Relations == nil {
		v.Relations = []domain.Relation{}
	}
	return v, nil
}

func (s *PG) graphState(ctx context.Context, snap string) domain.GraphState {
	var st string
	if err := s.pool.QueryRow(ctx, `SELECT state FROM graph_projections WHERE snapshot_id=$1`, snap).Scan(&st); err != nil {
		return domain.GraphPending
	}
	return domain.GraphState(st)
}

// PathsView is the stored path analysis.
type PathsView struct {
	State          domain.GraphState  `json:"graph_state"`
	Paths          []paths.Path       `json:"paths"`
	ChokePoints    []paths.ChokePoint `json:"choke_points"`
	Truncated      bool               `json:"truncated"`
	TruncateReason string             `json:"truncate_reason,omitempty"`
	Disclaimer     string             `json:"disclaimer"`
}

// PathFilter for listing.
type PathFilter struct {
	MinConfidence domain.Confidence
	Destination   string
	Through       string
}

// Paths returns potential paths of a scan (empty with GRAPH_PENDING until READY).
func (s *PG) Paths(ctx context.Context, ws, scanID string, f PathFilter) (PathsView, error) {
	snap, err := s.publishedSnapshot(ctx, ws, scanID)
	if err != nil {
		return PathsView{}, err
	}
	return s.pathsFor(ctx, snap, f)
}

func (s *PG) pathsFor(ctx context.Context, snap string, f PathFilter) (PathsView, error) {
	v := PathsView{State: s.graphState(ctx, snap), Paths: []paths.Path{}, ChokePoints: []paths.ChokePoint{}, Disclaimer: paths.Disclaimer}
	if v.State != domain.GraphReady {
		return v, nil
	}
	_ = s.pool.QueryRow(ctx, `SELECT paths_truncated, truncate_reason FROM graph_projections WHERE snapshot_id=$1`, snap).Scan(&v.Truncated, &v.TruncateReason)
	rows, err := s.pool.Query(ctx, `SELECT path_id, node_keys, relation_kinds, states, steps, confidence, priority, destination FROM potential_paths
		WHERE snapshot_id=$1 AND ($2='' OR destination=$2) AND ($3='' OR $3 = ANY(node_keys)) ORDER BY priority_max DESC, path_id LIMIT 500`, snap, f.Destination, f.Through)
	if err != nil {
		return v, wrap("paths", err)
	}
	defer rows.Close()
	for rows.Next() {
		var p paths.Path
		var states []string
		var steps, prio []byte
		var conf string
		if err := rows.Scan(&p.ID, &p.NodeKeys, &p.RelationKinds, &states, &steps, &conf, &prio, &p.Destination); err != nil {
			return v, err
		}
		for _, st := range states {
			p.States = append(p.States, domain.RelationState(st))
		}
		_ = json.Unmarshal(steps, &p.Steps)
		_ = json.Unmarshal(prio, &p.Priority)
		p.Confidence = domain.Confidence(conf)
		p.Disclaimer = paths.Disclaimer
		if f.MinConfidence != "" && p.Confidence.Rank() < f.MinConfidence.Rank() {
			continue
		}
		v.Paths = append(v.Paths, p)
	}
	if err := rows.Err(); err != nil {
		return v, err
	}
	cps, err := s.chokePoints(ctx, snap)
	v.ChokePoints = cps
	return v, err
}

func (s *PG) chokePoints(ctx context.Context, snap string) ([]paths.ChokePoint, error) {
	rows, err := s.pool.Query(ctx, `SELECT node_key, paths_cut, path_ids FROM choke_points WHERE snapshot_id=$1 ORDER BY paths_cut DESC, node_key LIMIT 100`, snap)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []paths.ChokePoint{}
	for rows.Next() {
		var c paths.ChokePoint
		if err := rows.Scan(&c.NodeKey, &c.PathsCut, &c.PathIDs); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// ChokePoints returns choke points of a scan.
func (s *PG) ChokePoints(ctx context.Context, ws, scanID string) (domain.GraphState, []paths.ChokePoint, error) {
	snap, err := s.publishedSnapshot(ctx, ws, scanID)
	if err != nil {
		return "", nil, err
	}
	st := s.graphState(ctx, snap)
	if st != domain.GraphReady {
		return st, []paths.ChokePoint{}, nil
	}
	cps, err := s.chokePoints(ctx, snap)
	return st, cps, err
}

// Gap is an UNKNOWN/ERROR evaluation.
type Gap struct {
	ResourceKey string `json:"resource_key"`
	PolicyID    string `json:"policy_id"`
	Status      string `json:"status"`
	ReasonCode  string `json:"reason_code"`
}

// Gaps lists coverage gaps of a scan (bounded).
func (s *PG) Gaps(ctx context.Context, ws, scanID string, limit int) ([]Gap, error) {
	snap, err := s.publishedSnapshot(ctx, ws, scanID)
	if err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `SELECT resource_key, policy_id, status, reason_code FROM evaluations WHERE snapshot_id=$1 AND status IN ('UNKNOWN','ERROR') ORDER BY resource_key, policy_id LIMIT $2`, snap, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Gap{}
	for rows.Next() {
		var g Gap
		if err := rows.Scan(&g.ResourceKey, &g.PolicyID, &g.Status, &g.ReasonCode); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}
