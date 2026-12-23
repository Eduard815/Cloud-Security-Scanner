package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"time"

	"github.com/jackc/pgx/v5"

	"cloud-security-scanner/internal/domain"
	"cloud-security-scanner/internal/graph"
	"cloud-security-scanner/internal/paths"
	"cloud-security-scanner/internal/scan"
)

// ClaimJob leases the next runnable job with SELECT ... FOR UPDATE SKIP LOCKED.
// An expired lease is reclaimed with a new attempt and a new fencing token, so
// the previous holder can no longer write.
func (s *PG) ClaimJob(ctx context.Context, owner string, kinds []string, lease time.Duration) (*Job, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }() // no-op after Commit
	var j Job
	var deadline int
	var srcID *string
	err = tx.QueryRow(ctx, `SELECT id, workspace_id, kind, ref_id, source_id::text, attempt, max_attempts, deadline_s FROM jobs
		WHERE kind = ANY($1) AND ((state='queued' AND next_run_at <= now()) OR (state='running' AND lease_until < now()))
		ORDER BY next_run_at, created_at FOR UPDATE SKIP LOCKED LIMIT 1`, kinds).
		Scan(&j.ID, &j.WorkspaceID, &j.Kind, &j.RefID, &srcID, &j.Attempt, &j.MaxAttempts, &deadline)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, wrap("claim", err)
	}
	if srcID != nil {
		j.SourceID = *srcID
	}
	if j.Attempt >= j.MaxAttempts {
		if _, err := tx.Exec(ctx, `UPDATE jobs SET state='failed', last_error='MAX_ATTEMPTS', updated_at=now() WHERE id=$1`, j.ID); err != nil {
			return nil, err
		}
		if j.Kind == "scan" {
			if _, err := tx.Exec(ctx, `UPDATE scans SET status='FAILED', phase='FAILED', error_code='MAX_ATTEMPTS', error_message='the scan failed after the maximum number of attempts', finished_at=now() WHERE id=$1`, j.RefID); err != nil {
				return nil, err
			}
		}
		return nil, tx.Commit(ctx)
	}
	err = tx.QueryRow(ctx, `UPDATE jobs SET state='running', attempt=attempt+1, lease_owner=$2, lease_until=now()+$3::interval, heartbeat_at=now(),
		fencing_token=nextval('fencing_seq'), updated_at=now() WHERE id=$1 RETURNING attempt, fencing_token`,
		j.ID, owner, fmt.Sprintf("%d milliseconds", lease.Milliseconds())).Scan(&j.Attempt, &j.FencingToken)
	if err != nil {
		return nil, wrap("lease", err)
	}
	j.LeaseOwner = owner
	j.Deadline = time.Duration(deadline) * time.Second
	return &j, tx.Commit(ctx)
}

// Heartbeat extends the lease if the fencing token is still current.
func (s *PG) Heartbeat(ctx context.Context, j *Job, lease time.Duration) error {
	tag, err := s.pool.Exec(ctx, `UPDATE jobs SET lease_until=now()+$3::interval, heartbeat_at=now() WHERE id=$1 AND fencing_token=$2 AND state='running'`,
		j.ID, j.FencingToken, fmt.Sprintf("%d milliseconds", lease.Milliseconds()))
	if err != nil {
		return wrap("heartbeat", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrLeaseLost
	}
	return nil
}

// fenced locks the job row and verifies the token inside tx.
func fenced(ctx context.Context, tx pgx.Tx, j *Job) error {
	var tok int64
	var state string
	if err := tx.QueryRow(ctx, `SELECT fencing_token, state FROM jobs WHERE id=$1 FOR UPDATE`, j.ID).Scan(&tok, &state); err != nil {
		return wrap("fence", err)
	}
	if tok != j.FencingToken || state != "running" {
		return ErrLeaseLost
	}
	return nil
}

// FinishJob marks the job done (fenced).
func (s *PG) FinishJob(ctx context.Context, j *Job) error {
	tag, err := s.pool.Exec(ctx, `UPDATE jobs SET state='done', lease_owner='', updated_at=now() WHERE id=$1 AND fencing_token=$2 AND state='running'`, j.ID, j.FencingToken)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrLeaseLost
	}
	return nil
}

// RetryOrFail requeues a transient failure with jittered backoff, or fails it.
func (s *PG) RetryOrFail(ctx context.Context, j *Job, code, msg string, transient bool) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }() // no-op after Commit
	if err := fenced(ctx, tx, j); err != nil {
		return err
	}
	if transient && j.Attempt < j.MaxAttempts {
		backoff := time.Duration(1<<j.Attempt) * 5 * time.Second
		backoff += time.Duration(rand.Int64N(int64(backoff / 2))) //nolint:gosec // retry jitter, not a security value
		if _, err := tx.Exec(ctx, `UPDATE jobs SET state='queued', next_run_at=now()+$2::interval, last_error=$3, lease_owner='', updated_at=now() WHERE id=$1`,
			j.ID, fmt.Sprintf("%d milliseconds", backoff.Milliseconds()), code); err != nil {
			return err
		}
		if j.Kind == "scan" {
			if _, err := tx.Exec(ctx, `UPDATE scans SET status='QUEUED', phase='RETRY_SCHEDULED', error_code=$2 WHERE id=$1`, j.RefID, code); err != nil {
				return err
			}
		}
		return tx.Commit(ctx)
	}
	if _, err := tx.Exec(ctx, `UPDATE jobs SET state='failed', last_error=$2, lease_owner='', updated_at=now() WHERE id=$1`, j.ID, code); err != nil {
		return err
	}
	switch j.Kind {
	case "scan":
		if _, err := tx.Exec(ctx, `DELETE FROM snapshots WHERE scan_id=$1 AND state='STAGING'`, j.RefID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE scans SET status='FAILED', phase='FAILED', error_code=$2, error_message=$3, finished_at=now() WHERE id=$1`, j.RefID, code, msg); err != nil {
			return err
		}
	case "graph":
		if _, err := tx.Exec(ctx, `UPDATE graph_projections SET state='ERROR', error_code=$2, updated_at=now() WHERE snapshot_id=$1`, j.RefID, code); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE scans SET graph_state='ERROR' WHERE snapshot_id=$1`, j.RefID); err != nil {
			return err
		}
	case "drift":
		if _, err := tx.Exec(ctx, `UPDATE drift_comparisons SET status='FAILED', error_code=$2, finished_at=now() WHERE id=$1`, j.RefID, code); err != nil {
			return err
		}
	case "proposal":
		// Without this the proposal stayed DRAFT forever and the UI showed "validation pending".
		// Like FinishProposal, the job writes only over a DRAFT or VALIDATING proposal.
		if _, err := tx.Exec(ctx, `UPDATE proposals SET state='FAILED', updated_at=now(),
			document = document || jsonb_build_object('state', 'FAILED', 'error_code', $2::text, 'error_message', $3::text)
			WHERE id=$1 AND state IN ('DRAFT','VALIDATING')`, j.RefID, code, msg); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

// ScanForJob loads the scan and checks cancellation.
func (s *PG) ScanForJob(ctx context.Context, j *Job) (Scan, Source, error) {
	sc, err := s.GetScan(ctx, j.WorkspaceID, j.RefID)
	if err != nil {
		return Scan{}, Source{}, err
	}
	src, err := s.GetSource(ctx, j.WorkspaceID, sc.SourceID)
	return sc, src, err
}

// SetScanPhase records progress (fenced); returns ErrCancelled if cancellation was requested.
func (s *PG) SetScanPhase(ctx context.Context, j *Job, phase domain.ScanStatus) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }() // no-op after Commit
	if err := fenced(ctx, tx, j); err != nil {
		return err
	}
	var cancel bool
	if err := tx.QueryRow(ctx, `UPDATE scans SET status=$2, phase=$2, started_at=COALESCE(started_at, now()) WHERE id=$1 RETURNING cancel_requested`, j.RefID, string(phase)).Scan(&cancel); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	if cancel {
		return ErrCancelled
	}
	return nil
}

// MarkCancelled finishes a cancelled scan without publishing anything.
func (s *PG) MarkCancelled(ctx context.Context, j *Job) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }() // no-op after Commit
	if err := fenced(ctx, tx, j); err != nil {
		return err
	}
	for _, q := range []string{
		`DELETE FROM snapshots WHERE scan_id=$1 AND state='STAGING'`,
		`UPDATE scans SET status='CANCELLED', phase='CANCELLED', finished_at=now() WHERE id=$1`,
	} {
		if _, err := tx.Exec(ctx, q, j.RefID); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE jobs SET state='cancelled', updated_at=now() WHERE id=$1`, j.ID); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// StageSnapshot writes the attempt's snapshot as STAGING (invisible to readers).
func (s *PG) StageSnapshot(ctx context.Context, j *Job, sc Scan, res *scan.Result) (string, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return "", err
	}
	defer func() { _ = tx.Rollback(ctx) }() // no-op after Commit
	if err := fenced(ctx, tx, j); err != nil {
		return "", err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM snapshots WHERE scan_id=$1 AND state='STAGING'`, sc.ID); err != nil {
		return "", err
	}
	snap := res.SnapshotID
	if !ValidID(snap) {
		snap = NewID()
	}
	if _, err := tx.Exec(ctx, `INSERT INTO snapshots (id, workspace_id, scan_id, source_id, attempt, fencing_token, state, complete, provider, scope, policy_version, score_version)
		VALUES ($1,$2,$3,$4,$5,$6,'STAGING',$7,$8,$9,$10,$11)`, snap, sc.WorkspaceID, sc.ID, sc.SourceID, j.Attempt, j.FencingToken,
		res.Status == domain.ScanCompleted, res.Provider, res.Scope, res.PolicyVersion, res.ScoreVersion); err != nil {
		return "", wrap("insert snapshot", err)
	}
	rows := make([][]any, 0, len(res.Resources))
	for _, r := range res.Resources {
		var tf []byte
		if r.Terraform != nil {
			tf = js(r.Terraform)
		}
		tags := r.Tags
		if tags == nil {
			tags = map[string]string{}
		}
		derived := r.Derived
		if derived == nil {
			derived = []string{}
		}
		rows = append(rows, []any{snap, r.Key, r.Type, r.Region, r.Name, r.Provider, js(r.Attributes), js(r.FieldStates), js(tags), js(derived), js(r.Provenance), tf, r.Provenance.ObservedAt, r.Hash})
	}
	if _, err := tx.CopyFrom(ctx, pgx.Identifier{"resources"}, []string{"snapshot_id", "resource_key", "type", "region", "name", "provider", "safe_attributes", "field_states", "tags", "derived_fields", "provenance", "terraform", "observed_at", "hash"}, pgx.CopyFromRows(rows)); err != nil {
		return "", wrap("copy resources", err)
	}
	rows = rows[:0]
	for _, e := range res.Evaluations {
		ev := e.Evidence
		if ev == nil {
			ev = map[string]any{}
		}
		fields := e.Fields
		if fields == nil {
			fields = []string{}
		}
		rows = append(rows, []any{snap, e.ResourceKey, e.PolicyID, e.PolicyVersion, string(e.Status), e.ReasonCode, js(ev), js(fields), e.CoverageRule})
	}
	if _, err := tx.CopyFrom(ctx, pgx.Identifier{"evaluations"}, []string{"snapshot_id", "resource_key", "policy_id", "policy_version", "status", "reason_code", "evidence", "fields", "coverage_rule"}, pgx.CopyFromRows(rows)); err != nil {
		return "", wrap("copy evaluations", err)
	}
	rows = rows[:0]
	for _, r := range res.Relations {
		rows = append(rows, []any{snap, r.From, r.To, r.Kind, string(r.State), r.EvidenceRef, r.ObservedAt})
	}
	if _, err := tx.CopyFrom(ctx, pgx.Identifier{"relations"}, []string{"snapshot_id", "from_key", "to_key", "kind", "state", "evidence_ref", "observed_at"}, pgx.CopyFromRows(rows)); err != nil {
		return "", wrap("copy relations", err)
	}
	rows = rows[:0]
	if res.Graph != nil {
		for _, n := range res.Graph.Nodes {
			rows = append(rows, []any{snap, n.Key, n.Kind, n.Type, n.Name, n.Classification})
		}
	}
	if _, err := tx.CopyFrom(ctx, pgx.Identifier{"graph_nodes"}, []string{"snapshot_id", "key", "kind", "type", "name", "classification"}, pgx.CopyFromRows(rows)); err != nil {
		return "", wrap("copy nodes", err)
	}
	rows = rows[:0]
	for _, f := range res.Findings {
		rows = append(rows, []any{NewID(), snap, sc.WorkspaceID, f.Fingerprint, f.ResourceKey, f.ResourceType, f.ResourceName, f.PolicyID, f.PolicyVersion, f.Title,
			string(f.Severity), js(f.Priority), f.Priority.Max, string(f.Confidence), string(f.Lifecycle), f.ReasonCode, js(f.Evidence), f.RemediationTemplateID, f.Recommendation, f.FirstSeen, f.LastSeen})
	}
	if _, err := tx.CopyFrom(ctx, pgx.Identifier{"findings"}, []string{"id", "snapshot_id", "workspace_id", "fingerprint", "resource_key", "resource_type", "resource_name", "policy_id", "policy_version", "title",
		"severity", "priority", "priority_max", "confidence", "lifecycle", "reason_code", "evidence", "remediation_template_id", "recommendation", "first_seen", "last_seen"}, pgx.CopyFromRows(rows)); err != nil {
		return "", wrap("copy findings", err)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM coverage WHERE scan_id=$1`, sc.ID); err != nil {
		return "", err
	}
	for _, c := range res.Coverage {
		if _, err := tx.Exec(ctx, `INSERT INTO coverage (scan_id, collector, region, status, pages, count, error_code, detail, required) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
			ON CONFLICT (scan_id, collector, region) DO UPDATE SET status=EXCLUDED.status, count=coverage.count+EXCLUDED.count`,
			sc.ID, c.Collector, c.Region, string(c.Status), c.Pages, c.Count, c.ErrorCode, c.Detail, c.Required); err != nil {
			return "", err
		}
	}
	return snap, tx.Commit(ctx)
}

// PublishSnapshot atomically makes the staged snapshot visible, finishes the
// scan and enqueues the graph job (outbox) in the same transaction.
func (s *PG) PublishSnapshot(ctx context.Context, j *Job, scanID, snap string, res *scan.Result) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }() // no-op after Commit
	if err := fenced(ctx, tx, j); err != nil {
		return err
	}
	var cancel bool
	if err := tx.QueryRow(ctx, `SELECT cancel_requested FROM scans WHERE id=$1 FOR UPDATE`, scanID).Scan(&cancel); err != nil {
		return err
	}
	if cancel {
		return ErrCancelled
	}
	tag, err := tx.Exec(ctx, `UPDATE snapshots SET state='PUBLISHED', published_at=now() WHERE id=$1 AND state='STAGING' AND fencing_token=$2`, snap, j.FencingToken)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrLeaseLost
	}
	if _, err := tx.Exec(ctx, `UPDATE scans SET status=$2, phase=$2, snapshot_id=$3, counts=$4, policy_version=$5, graph_state='PENDING', finished_at=now() WHERE id=$1`,
		scanID, string(res.Status), snap, js(res.Counts), res.PolicyVersion); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO graph_projections (snapshot_id, state, backend) VALUES ($1,'PENDING','') ON CONFLICT (snapshot_id) DO NOTHING`, snap); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO jobs (id, workspace_id, kind, ref_id, state, deadline_s, max_attempts) VALUES ($1,$2,'graph',$3,'queued',120,5)`, NewID(), j.WorkspaceID, snap); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE jobs SET state='done', updated_at=now() WHERE id=$1`, j.ID); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// Previous returns the state of the last published snapshot of a source.
func (s *PG) Previous(ctx context.Context, ws, sourceID string) (*scan.Previous, error) {
	var snap string
	var complete bool
	err := s.pool.QueryRow(ctx, `SELECT id, complete FROM snapshots WHERE workspace_id=$1 AND source_id=$2 AND state='PUBLISHED' ORDER BY published_at DESC LIMIT 1`, ws, sourceID).Scan(&snap, &complete)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	prev := &scan.Previous{Complete: complete, ResourceKeys: map[string]string{}}
	rows, err := s.pool.Query(ctx, `SELECT `+findingCols+` FROM findings WHERE snapshot_id=$1 AND lifecycle <> 'RESOLVED'`, snap)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		f, _, err := findingRow(rows)
		if err != nil {
			return nil, err
		}
		prev.Findings = append(prev.Findings, f)
	}
	return prev, rows.Err()
}

// SnapshotResources loads the resources of a published snapshot.
func (s *PG) SnapshotResources(ctx context.Context, ws, snap string) ([]domain.Resource, domain.Coverage, string, error) {
	var scanID, provider string
	if err := s.pool.QueryRow(ctx, `SELECT scan_id, provider FROM snapshots WHERE id=$1 AND workspace_id=$2 AND state='PUBLISHED'`, snap, ws).Scan(&scanID, &provider); err != nil {
		return nil, nil, "", wrap("snapshot", notFound(err))
	}
	rows, err := s.pool.Query(ctx, `SELECT resource_key, type, region, name, provider, safe_attributes, field_states, tags, derived_fields, provenance, terraform, hash FROM resources WHERE snapshot_id=$1 ORDER BY resource_key`, snap)
	if err != nil {
		return nil, nil, "", err
	}
	defer rows.Close()
	var out []domain.Resource
	for rows.Next() {
		var r domain.Resource
		var attrs, states, tags, derived, prov, tf []byte
		if err := rows.Scan(&r.Key, &r.Type, &r.Region, &r.Name, &r.Provider, &attrs, &states, &tags, &derived, &prov, &tf, &r.Hash); err != nil {
			return nil, nil, "", err
		}
		_ = json.Unmarshal(attrs, &r.Attributes)
		_ = json.Unmarshal(states, &r.FieldStates)
		_ = json.Unmarshal(tags, &r.Tags)
		_ = json.Unmarshal(derived, &r.Derived)
		_ = json.Unmarshal(prov, &r.Provenance)
		if len(tf) > 0 {
			r.Terraform = &domain.TerraformMeta{}
			_ = json.Unmarshal(tf, r.Terraform)
		}
		if n := len(r.Key); n > 0 {
			r.NativeID = lastPart(r.Key)
		}
		out = append(out, r)
	}
	cov, err := s.coverage(ctx, scanID)
	return out, cov, provider, err
}

func lastPart(k string) string {
	for i := len(k) - 1; i >= 0; i-- {
		if k[i] == ':' {
			return k[i+1:]
		}
	}
	return k
}

// SnapshotFindings returns the non-resolved findings of a snapshot.
func (s *PG) SnapshotFindings(ctx context.Context, snap string) ([]domain.Finding, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+findingCols+` FROM findings WHERE snapshot_id=$1 AND lifecycle <> 'RESOLVED'`, snap)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.Finding
	for rows.Next() {
		f, _, err := findingRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// SaveGraphResult records a READY projection and the path analysis (fenced).
func (s *PG) SaveGraphResult(ctx context.Context, j *Job, snap, backend string, g *graph.Graph, out paths.Outcome) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }() // no-op after Commit
	if err := fenced(ctx, tx, j); err != nil {
		return err
	}
	for _, q := range []string{`DELETE FROM potential_paths WHERE snapshot_id=$1`, `DELETE FROM choke_points WHERE snapshot_id=$1`} {
		if _, err := tx.Exec(ctx, q, snap); err != nil {
			return err
		}
	}
	rows := make([][]any, 0, len(out.Paths))
	for _, p := range out.Paths {
		states := make([]string, len(p.States))
		for i, st := range p.States {
			states[i] = string(st)
		}
		rows = append(rows, []any{snap, p.ID, p.NodeKeys, p.RelationKinds, states, js(p.Steps), string(p.Confidence), js(p.Priority), p.Priority.Max, p.Destination})
	}
	if _, err := tx.CopyFrom(ctx, pgx.Identifier{"potential_paths"}, []string{"snapshot_id", "path_id", "node_keys", "relation_kinds", "states", "steps", "confidence", "priority", "priority_max", "destination"}, pgx.CopyFromRows(rows)); err != nil {
		return wrap("copy paths", err)
	}
	rows = rows[:0]
	for _, c := range out.ChokePoints {
		rows = append(rows, []any{snap, c.NodeKey, c.PathsCut, c.PathIDs})
	}
	if _, err := tx.CopyFrom(ctx, pgx.Identifier{"choke_points"}, []string{"snapshot_id", "node_key", "paths_cut", "path_ids"}, pgx.CopyFromRows(rows)); err != nil {
		return wrap("copy choke points", err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO graph_projections (snapshot_id, state, backend, node_count, relation_count, paths_truncated, truncate_reason, updated_at)
		VALUES ($1,'READY',$2,$3,$4,$5,$6,now()) ON CONFLICT (snapshot_id) DO UPDATE SET state='READY', backend=$2, node_count=$3, relation_count=$4,
		paths_truncated=$5, truncate_reason=$6, error_code='', version=graph_projections.version+1, updated_at=now()`,
		snap, backend, len(g.Nodes), len(g.Relations), out.Truncated, out.TruncateReason); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE scans SET graph_state='READY' WHERE snapshot_id=$1`, snap); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE jobs SET state='done', updated_at=now() WHERE id=$1`, j.ID); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// QueueDepth counts queued jobs by kind.
func (s *PG) QueueDepth(ctx context.Context) (map[string]int, error) {
	rows, err := s.pool.Query(ctx, `SELECT kind, count(*) FROM jobs WHERE state='queued' GROUP BY kind`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{"scan": 0, "graph": 0, "drift": 0, "proposal": 0}
	for rows.Next() {
		var k string
		var n int
		if err := rows.Scan(&k, &n); err != nil {
			return nil, err
		}
		out[k] = n
	}
	return out, rows.Err()
}
