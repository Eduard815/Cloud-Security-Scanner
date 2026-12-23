package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"cloud-security-scanner/internal/domain"
	"cloud-security-scanner/internal/drift"
	"cloud-security-scanner/internal/paths"
)

// ---- drift -----------------------------------------------------------------------

// DriftComparison is a stored comparison.
type DriftComparison struct {
	ID                 string              `json:"id"`
	BaselineSnapshotID string              `json:"baseline_snapshot_id"`
	ObservedSnapshotID string              `json:"observed_snapshot_id"`
	Confirmation       *drift.Confirmation `json:"confirmation,omitempty"`
	Operator           []drift.Mapping     `json:"operator_mappings"`
	Mode               string              `json:"mode"`
	Status             string              `json:"status"`
	ErrorCode          string              `json:"error_code,omitempty"`
	Diffs              []DriftRow          `json:"diffs"`
	CreatedAt          time.Time           `json:"created_at"`
	FinishedAt         *time.Time          `json:"finished_at,omitempty"`
}

// DriftRow is a diff with the DRIFT-01 status.
type DriftRow struct {
	drift.Diff
	DriftRuleStatus string `json:"drift_rule_status"`
}

// CreateDrift enqueues a comparison between two published snapshots of the workspace.
func (s *PG) CreateDrift(ctx context.Context, ws, baseline, observed string, conf *drift.Confirmation, op []drift.Mapping) (string, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return "", err
	}
	defer func() { _ = tx.Rollback(ctx) }() // no-op after Commit
	var n int
	if err := tx.QueryRow(ctx, `SELECT count(DISTINCT id) FROM snapshots WHERE workspace_id=$1 AND state='PUBLISHED' AND id IN ($2::uuid, $3::uuid)`, ws, baseline, observed).Scan(&n); err != nil {
		return "", err
	}
	if n != 2 {
		return "", ErrNotFound
	}
	id := NewID()
	var confJSON []byte
	if conf != nil {
		confJSON = js(conf)
	}
	if op == nil {
		op = []drift.Mapping{}
	}
	if _, err := tx.Exec(ctx, `INSERT INTO drift_comparisons (id, workspace_id, baseline_snapshot_id, observed_snapshot_id, confirmation, operator_mappings, status) VALUES ($1,$2,$3,$4,$5,$6,'QUEUED')`,
		id, ws, baseline, observed, confJSON, js(op)); err != nil {
		return "", err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO jobs (id, workspace_id, kind, ref_id, state, deadline_s) VALUES ($1,$2,'drift',$3,'queued',300)`, NewID(), ws, id); err != nil {
		return "", err
	}
	return id, tx.Commit(ctx)
}

// GetDrift reads a comparison with its results.
func (s *PG) GetDrift(ctx context.Context, ws, id string) (DriftComparison, error) {
	var d DriftComparison
	var conf, op []byte
	err := s.pool.QueryRow(ctx, `SELECT id, baseline_snapshot_id, observed_snapshot_id, confirmation, operator_mappings, mode, status, error_code, created_at, finished_at
		FROM drift_comparisons WHERE workspace_id=$1 AND id=$2`, ws, id).Scan(&d.ID, &d.BaselineSnapshotID, &d.ObservedSnapshotID, &conf, &op, &d.Mode, &d.Status, &d.ErrorCode, &d.CreatedAt, &d.FinishedAt)
	if err != nil {
		return d, wrap("get drift", notFound(err))
	}
	if len(conf) > 0 {
		d.Confirmation = &drift.Confirmation{}
		_ = json.Unmarshal(conf, d.Confirmation)
	}
	_ = json.Unmarshal(op, &d.Operator)
	rows, err := s.pool.Query(ctx, `SELECT tf_address, live_key, resource_type, field_path, state, baseline_value, observed_value, security_relevant, verified_by, replace, reason, drift_rule_status
		FROM drift_results WHERE comparison_id=$1 ORDER BY seq`, id)
	if err != nil {
		return d, err
	}
	defer rows.Close()
	d.Diffs = []DriftRow{}
	for rows.Next() {
		var r DriftRow
		var st string
		var bv, ov []byte
		if err := rows.Scan(&r.TFAddress, &r.LiveKey, &r.ResourceType, &r.FieldPath, &st, &bv, &ov, &r.SecurityRelevant, &r.VerifiedBy, &r.Replace, &r.Reason, &r.DriftRuleStatus); err != nil {
			return d, err
		}
		r.State = drift.State(st)
		r.Mode = d.Mode
		_ = json.Unmarshal(bv, &r.BaselineValue)
		_ = json.Unmarshal(ov, &r.ObservedValue)
		d.Diffs = append(d.Diffs, r)
	}
	return d, rows.Err()
}

// SaveDrift stores results (fenced) and remembers verified mappings.
func (s *PG) SaveDrift(ctx context.Context, j *Job, res drift.Result, ruleStatus map[string]domain.Status) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }() // no-op after Commit
	if err := fenced(ctx, tx, j); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM drift_results WHERE comparison_id=$1`, j.RefID); err != nil {
		return err
	}
	rows := make([][]any, 0, len(res.Diffs))
	for i, d := range res.Diffs {
		var bv, ov []byte
		if d.BaselineValue != nil {
			bv = js(d.BaselineValue)
		}
		if d.ObservedValue != nil {
			ov = js(d.ObservedValue)
		}
		rs := string(ruleStatus[d.TFAddress+"|"+d.LiveKey+"|"+d.FieldPath])
		rows = append(rows, []any{j.RefID, i, d.TFAddress, d.LiveKey, d.ResourceType, d.FieldPath, string(d.State), bv, ov, d.SecurityRelevant, d.VerifiedBy, d.Replace, d.Reason, rs})
	}
	if _, err := tx.CopyFrom(ctx, pgx.Identifier{"drift_results"}, []string{"comparison_id", "seq", "tf_address", "live_key", "resource_type", "field_path", "state",
		"baseline_value", "observed_value", "security_relevant", "verified_by", "replace", "reason", "drift_rule_status"}, pgx.CopyFromRows(rows)); err != nil {
		return wrap("copy drift", err)
	}
	for _, m := range res.Mappings {
		if _, err := tx.Exec(ctx, `INSERT INTO mappings (workspace_id, tf_address, live_key, verified_by) VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING`, j.WorkspaceID, m.TFAddress, m.LiveKey, m.VerifiedBy); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE drift_comparisons SET status='COMPLETED', mode=$2, finished_at=now() WHERE id=$1`, j.RefID, res.Mode); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE jobs SET state='done', updated_at=now() WHERE id=$1`, j.ID); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// DriftInput loads a comparison request.
func (s *PG) DriftInput(ctx context.Context, j *Job) (DriftComparison, error) {
	return s.GetDrift(ctx, j.WorkspaceID, j.RefID)
}

// MappingFor returns a verified tf_address for a live key (or the address of a terraform key).
func (s *PG) MappingFor(ctx context.Context, ws, key string) (string, error) {
	var addr string
	err := s.pool.QueryRow(ctx, `SELECT tf_address FROM mappings WHERE workspace_id=$1 AND live_key=$2 ORDER BY verified_by LIMIT 1`, ws, key).Scan(&addr)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return addr, err
}

// ---- proposals ----------------------------------------------------------------------

// Every write to a proposal is conditional, so that repeated or late work never
// drops an approval or a publication:
//   - StartProposal (a request) leaves a proposal alone while it has an active
//     job, an approval in force, or a pull request;
//   - FinishProposal and RetryOrFail (the job) are fenced and write only over a
//     DRAFT or VALIDATING proposal;
//   - UpdateProposal (approve, publish) writes only if nothing changed since the
//     caller read the proposal (optimistic check on updated_at).

// StartProposal stores a requested proposal as DRAFT and enqueues its validation,
// or returns the proposal with this id unchanged when it must be kept: a job for
// it is queued or running, its approval is in force, or it was published. Any
// other existing proposal (failed, rejected, validated, incomplete, an expired
// approval, a draft without a job) is validated again. Returns the stored
// proposal and whether a job was enqueued. The row lock serializes concurrent
// requests, so a proposal never has two active jobs.
func (s *PG) StartProposal(ctx context.Context, p ProposalRecord) (ProposalRecord, bool, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return p, false, wrap("start proposal", err)
	}
	defer func() { _ = tx.Rollback(ctx) }() // no-op after Commit
	tag, err := tx.Exec(ctx, `INSERT INTO proposals (id, workspace_id, finding_id, document, state, patch_hash, base_sha, repository)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT (id) DO NOTHING`,
		p.ID, p.WorkspaceID, p.FindingID, []byte(p.Document), p.State, p.PatchHash, p.BaseSHA, p.Repository)
	if err != nil {
		return p, false, wrap("start proposal", err)
	}
	if tag.RowsAffected() == 0 {
		var cur ProposalRecord
		var keep bool
		err := tx.QueryRow(ctx, `SELECT id, workspace_id, finding_id, document, state, patch_hash, base_sha, repository, created_at, updated_at,
				COALESCE(state = 'PUBLISHED' OR (state = 'APPROVED' AND (document->>'approval_expires_at')::timestamptz > now()), false)
			FROM proposals WHERE id=$1 AND workspace_id=$2 FOR UPDATE`, p.ID, p.WorkspaceID).
			Scan(&cur.ID, &cur.WorkspaceID, &cur.FindingID, &cur.Document, &cur.State, &cur.PatchHash, &cur.BaseSHA, &cur.Repository, &cur.CreatedAt, &cur.UpdatedAt, &keep)
		if err != nil {
			return p, false, wrap("start proposal", notFound(err))
		}
		if !keep {
			// A separate statement: under READ COMMITTED it sees the job of a request
			// that held the row lock before this one.
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM jobs WHERE kind='proposal' AND ref_id=$1 AND state IN ('queued','running'))`, p.ID).
				Scan(&keep); err != nil {
				return p, false, wrap("start proposal", err)
			}
		}
		if keep {
			return cur, false, wrap("start proposal", tx.Commit(ctx))
		}
		if _, err := tx.Exec(ctx, `UPDATE proposals SET document=$3, state=$4, patch_hash=$5, base_sha=$6, repository=$7, updated_at=now() WHERE id=$1 AND workspace_id=$2`,
			p.ID, p.WorkspaceID, []byte(p.Document), p.State, p.PatchHash, p.BaseSHA, p.Repository); err != nil {
			return p, false, wrap("start proposal", err)
		}
	}
	if _, err := tx.Exec(ctx, `INSERT INTO jobs (id, workspace_id, kind, ref_id, state, deadline_s, max_attempts) VALUES ($1,$2,'proposal',$3,'queued',600,2)`,
		NewID(), p.WorkspaceID, p.ID); err != nil {
		return p, false, wrap("start proposal", err)
	}
	return p, true, wrap("start proposal", tx.Commit(ctx))
}

// FinishProposal stores the job's result and completes the job in one fenced
// transaction: a worker whose lease was lost writes nothing, and the result
// replaces only a DRAFT or VALIDATING proposal.
func (s *PG) FinishProposal(ctx context.Context, j *Job, p ProposalRecord) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return wrap("finish proposal", err)
	}
	defer func() { _ = tx.Rollback(ctx) }() // no-op after Commit
	if err := fenced(ctx, tx, j); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE proposals SET document=$3, state=$4, patch_hash=$5, base_sha=$6, updated_at=now()
		WHERE id=$1 AND workspace_id=$2 AND state IN ('DRAFT','VALIDATING')`,
		p.ID, p.WorkspaceID, []byte(p.Document), p.State, p.PatchHash, p.BaseSHA); err != nil {
		return wrap("finish proposal", err)
	}
	if _, err := tx.Exec(ctx, `UPDATE jobs SET state='done', lease_owner='', updated_at=now() WHERE id=$1`, j.ID); err != nil {
		return wrap("finish proposal", err)
	}
	return wrap("finish proposal", tx.Commit(ctx))
}

// UpdateProposal writes a state change (approval, publication) only if the
// proposal is unchanged since it was read: p.UpdatedAt must still be the stored
// value. Otherwise ErrProposalChanged.
func (s *PG) UpdateProposal(ctx context.Context, p ProposalRecord) error {
	tag, err := s.pool.Exec(ctx, `UPDATE proposals SET document=$3, state=$4, patch_hash=$5, base_sha=$6, updated_at=now()
		WHERE id=$1 AND workspace_id=$2 AND updated_at=$7`,
		p.ID, p.WorkspaceID, []byte(p.Document), p.State, p.PatchHash, p.BaseSHA, p.UpdatedAt)
	if err != nil {
		return wrap("update proposal", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrProposalChanged
	}
	return nil
}

// GetProposal reads a proposal of the workspace.
func (s *PG) GetProposal(ctx context.Context, ws, id string) (ProposalRecord, error) {
	var p ProposalRecord
	err := s.pool.QueryRow(ctx, `SELECT id, workspace_id, finding_id, document, state, patch_hash, base_sha, repository, created_at, updated_at FROM proposals WHERE workspace_id=$1 AND id=$2`, ws, id).
		Scan(&p.ID, &p.WorkspaceID, &p.FindingID, &p.Document, &p.State, &p.PatchHash, &p.BaseSHA, &p.Repository, &p.CreatedAt, &p.UpdatedAt)
	return p, wrap("get proposal", notFound(err))
}

// ---- read models for the service layer / MCP ------------------------------------------

// SnapshotInfo describes a published snapshot.
type SnapshotInfo struct {
	ID          string    `json:"snapshot_id"`
	ScanID      string    `json:"scan_id"`
	Complete    bool      `json:"complete"`
	Status      string    `json:"scan_status"`
	Provider    string    `json:"provider"`
	PublishedAt time.Time `json:"published_at"`
}

// SnapshotFilter narrows LatestSnapshots to one source or one provider (empty: whole workspace).
type SnapshotFilter struct {
	SourceID string
	Provider string
}

// LatestSnapshots returns the newest published snapshots of the workspace (completeOnly filters partial ones).
func (s *PG) LatestSnapshots(ctx context.Context, ws string, completeOnly bool, n int) ([]SnapshotInfo, error) {
	return s.LatestSnapshotsOf(ctx, ws, SnapshotFilter{}, completeOnly, n)
}

// LatestSnapshotsOf is LatestSnapshots restricted by f. A workspace holds several
// sources (AWS, Terraform, Kubernetes, Azure); a question about one resource must be
// answered from the snapshots of its own source, not from whichever source ran last.
func (s *PG) LatestSnapshotsOf(ctx context.Context, ws string, f SnapshotFilter, completeOnly bool, n int) ([]SnapshotInfo, error) {
	rows, err := s.pool.Query(ctx, `SELECT s.id, s.scan_id, s.complete, sc.status, s.provider, s.published_at FROM snapshots s JOIN scans sc ON sc.id=s.scan_id
		WHERE s.workspace_id=$1 AND s.state='PUBLISHED' AND (NOT $2 OR s.complete)
		  AND ($4 = '' OR s.source_id::text = $4) AND ($5 = '' OR s.provider = $5)
		ORDER BY s.published_at DESC LIMIT $3`, ws, completeOnly, n, f.SourceID, f.Provider)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SnapshotInfo
	for rows.Next() {
		var si SnapshotInfo
		if err := rows.Scan(&si.ID, &si.ScanID, &si.Complete, &si.Status, &si.Provider, &si.PublishedAt); err != nil {
			return nil, err
		}
		out = append(out, si)
	}
	return out, rows.Err()
}

// SourceOfResource returns the source whose most recent published snapshot holds the key.
func (s *PG) SourceOfResource(ctx context.Context, ws, key string) (string, error) {
	var src string
	err := s.pool.QueryRow(ctx, `SELECT s.source_id::text FROM resources r JOIN snapshots s ON s.id=r.snapshot_id
		WHERE r.resource_key=$2 AND s.workspace_id=$1 AND s.state='PUBLISHED' ORDER BY s.published_at DESC LIMIT 1`, ws, key).Scan(&src)
	return src, wrap("resource", notFound(err))
}

// FindingsForResource lists non-resolved findings of a resource in a snapshot.
func (s *PG) FindingsForResource(ctx context.Context, snap, key string, limit int) ([]domain.Finding, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+findingCols+` FROM findings WHERE snapshot_id=$1 AND resource_key=$2 AND lifecycle <> 'RESOLVED' ORDER BY priority_max DESC, id LIMIT $3`, snap, key, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.Finding{}
	for rows.Next() {
		f, _, err := findingRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// PathsThrough returns stored paths containing key.
func (s *PG) PathsThrough(ctx context.Context, snap, key string) (PathsView, error) {
	return s.pathsFor(ctx, snap, PathFilter{Through: key})
}

// ResourceIn reads one resource of a snapshot.
func (s *PG) ResourceIn(ctx context.Context, snap, key string) (ResourceRow, error) {
	var r ResourceRow
	err := s.pool.QueryRow(ctx, `SELECT resource_key, type, region, name, provider, safe_attributes, field_states, tags, derived_fields, provenance, terraform, observed_at, hash
		FROM resources WHERE snapshot_id=$1 AND resource_key=$2`, snap, key).
		Scan(&r.Key, &r.Type, &r.Region, &r.Name, &r.Provider, &r.Attributes, &r.FieldStates, &r.Tags, &r.Derived, &r.Provenance, &r.Terraform, &r.ObservedAt, &r.Hash)
	return r, wrap("resource", notFound(err))
}

// RelationsInto returns relations of a kind arriving at key.
func (s *PG) RelationsInto(ctx context.Context, snap, key, kind string) ([]domain.Relation, error) {
	rows, err := s.pool.Query(ctx, `SELECT from_key, to_key, kind, state, evidence_ref, observed_at FROM relations WHERE snapshot_id=$1 AND to_key=$2 AND kind=$3`, snap, key, kind)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.Relation{}
	for rows.Next() {
		var r domain.Relation
		var st string
		if err := rows.Scan(&r.From, &r.To, &r.Kind, &st, &r.EvidenceRef, &r.ObservedAt); err != nil {
			return nil, err
		}
		r.State = domain.RelationState(st)
		out = append(out, r)
	}
	return out, rows.Err()
}

// CoverageOfSnapshot returns the coverage of the scan behind a snapshot.
func (s *PG) CoverageOfSnapshot(ctx context.Context, snap string) (domain.Coverage, error) {
	var scanID string
	if err := s.pool.QueryRow(ctx, `SELECT scan_id FROM snapshots WHERE id=$1`, snap).Scan(&scanID); err != nil {
		return nil, wrap("coverage", notFound(err))
	}
	return s.coverage(ctx, scanID)
}

// ExportData is the sanitized export of a scan.
type ExportData struct {
	Scan      Scan             `json:"scan"`
	Resources []ResourceRow    `json:"resources"`
	Findings  []domain.Finding `json:"findings"`
	Gaps      []Gap            `json:"coverage_gaps"`
	Paths     PathsView        `json:"potential_paths"`
}

// Export collects a bounded, sanitized export.
func (s *PG) Export(ctx context.Context, ws, scanID string) (ExportData, error) {
	var out ExportData
	sc, err := s.GetScan(ctx, ws, scanID)
	if err != nil {
		return out, err
	}
	out.Scan = sc
	cur := ""
	for i := 0; i < 500; i++ {
		p, err := s.ListResources(ctx, ws, scanID, ResourceFilter{}, cur, 100)
		if err != nil {
			return out, err
		}
		out.Resources = append(out.Resources, p.Items...)
		if p.NextCursor == "" {
			break
		}
		cur = p.NextCursor
	}
	cur = ""
	for i := 0; i < 500; i++ {
		p, err := s.ListFindings(ctx, ws, scanID, FindingFilter{}, cur, 100)
		if err != nil {
			return out, err
		}
		out.Findings = append(out.Findings, p.Items...)
		if p.NextCursor == "" {
			break
		}
		cur = p.NextCursor
	}
	if out.Gaps, err = s.Gaps(ctx, ws, scanID, 10000); err != nil {
		return out, err
	}
	out.Paths, err = s.Paths(ctx, ws, scanID, PathFilter{})
	if out.Paths.Paths == nil {
		out.Paths.Paths = []paths.Path{}
	}
	return out, err
}

// SetGraphError marks a projection failure without touching findings.
func (s *PG) SetGraphError(ctx context.Context, snap, code string) error {
	_, err := s.pool.Exec(ctx, `UPDATE graph_projections SET state='ERROR', error_code=$2, updated_at=now() WHERE snapshot_id=$1`, snap, code)
	if err == nil {
		_, err = s.pool.Exec(ctx, `UPDATE scans SET graph_state='ERROR' WHERE snapshot_id=$1`, snap)
	}
	return err
}
