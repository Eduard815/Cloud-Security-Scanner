package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	"cloud-security-scanner/internal/domain"
	"cloud-security-scanner/migrations"
)

// PG is the PostgreSQL store.
type PG struct {
	pool *pgxpool.Pool
}

// Open connects with a bounded pool.
func Open(ctx context.Context, dsn string) (*PG, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, wrap("parse dsn", err)
	}
	if cfg.MaxConns > 16 {
		cfg.MaxConns = 16
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, wrap("connect", err)
	}
	return &PG{pool: pool}, nil
}

// Close releases the pool.
func (s *PG) Close() { s.pool.Close() }

// Ping checks readiness.
func (s *PG) Ping(ctx context.Context) error { return s.pool.Ping(ctx) }

// Migrate applies the embedded goose migrations.
func Migrate(ctx context.Context, dsn string) error {
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	goose.SetBaseFS(migrations.FS)
	if err := goose.SetDialect("postgres"); err != nil {
		return err
	}
	goose.SetLogger(goose.NopLogger())
	return goose.UpContext(ctx, db, ".")
}

var _ = stdlib.GetDefaultDriver // registers the "pgx" database/sql driver

func isUnique(err error) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) && pe.Code == "23505"
}

func notFound(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	return err
}

func js(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		return []byte("null")
	}
	return b
}

// ---- tokens --------------------------------------------------------------------

// CreateToken stores a token hash (the token itself is never stored).
func (s *PG) CreateToken(ctx context.Context, ws, name, role, hash string, expires *time.Time) (string, error) {
	id := NewID()
	_, err := s.pool.Exec(ctx, `INSERT INTO api_tokens (id, workspace_id, name, token_hash, role, expires_at) VALUES ($1,$2,$3,$4,$5,$6)
		ON CONFLICT (token_hash) DO NOTHING`, id, ws, name, hash, role, expires)
	return id, wrap("create token", err)
}

// LookupToken resolves a token hash to a principal.
func (s *PG) LookupToken(ctx context.Context, hash string, now time.Time) (Principal, error) {
	var p Principal
	var exp *time.Time
	err := s.pool.QueryRow(ctx, `SELECT id, workspace_id, role, name, expires_at FROM api_tokens WHERE token_hash=$1`, hash).
		Scan(&p.TokenID, &p.WorkspaceID, &p.Role, &p.Name, &exp)
	if err != nil {
		return Principal{}, wrap("lookup token", notFound(err))
	}
	if exp != nil && now.After(*exp) {
		return Principal{}, ErrNotFound
	}
	return p, nil
}

// ---- audit ---------------------------------------------------------------------

// Audit appends an event. Details must already be safe.
func (s *PG) Audit(ctx context.Context, ws, actor, action, target string, details map[string]any, requestID string) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO audit_events (workspace_id, actor, action, target, details, request_id) VALUES ($1,$2,$3,$4,$5,$6)`,
		ws, actor, action, target, js(details), requestID)
	return wrap("audit", err)
}

// AuditEvent is one audit row.
type AuditEvent struct {
	Actor     string          `json:"actor"`
	Action    string          `json:"action"`
	Target    string          `json:"target"`
	Details   json.RawMessage `json:"details"`
	RequestID string          `json:"request_id"`
	At        time.Time       `json:"at"`
}

// ListAudit returns the latest events.
func (s *PG) ListAudit(ctx context.Context, ws string, limit int) ([]AuditEvent, error) {
	rows, err := s.pool.Query(ctx, `SELECT actor, action, target, details, request_id, at FROM audit_events WHERE workspace_id=$1 ORDER BY at DESC, id DESC LIMIT $2`, ws, clampLimit(limit))
	if err != nil {
		return nil, wrap("list audit", err)
	}
	defer rows.Close()
	var out []AuditEvent
	for rows.Next() {
		var e AuditEvent
		if err := rows.Scan(&e.Actor, &e.Action, &e.Target, &e.Details, &e.RequestID, &e.At); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// ---- sources -------------------------------------------------------------------

// CreateSource stores a source.
func (s *PG) CreateSource(ctx context.Context, src Source) (Source, error) {
	src.ID = NewID()
	err := s.pool.QueryRow(ctx, `INSERT INTO sources (id, workspace_id, name, provider, mode, allowed_scope) VALUES ($1,$2,$3,$4,$5,$6) RETURNING created_at`,
		src.ID, src.WorkspaceID, src.Name, src.Provider, src.Mode, []byte(src.AllowedScope)).Scan(&src.CreatedAt)
	if isUnique(err) {
		return Source{}, ErrConflict
	}
	return src, wrap("create source", err)
}

// GetSource reads one source of the workspace.
func (s *PG) GetSource(ctx context.Context, ws, id string) (Source, error) {
	var src Source
	err := s.pool.QueryRow(ctx, `SELECT id, workspace_id, name, provider, mode, allowed_scope, created_at FROM sources WHERE workspace_id=$1 AND id=$2`, ws, id).
		Scan(&src.ID, &src.WorkspaceID, &src.Name, &src.Provider, &src.Mode, &src.AllowedScope, &src.CreatedAt)
	return src, wrap("get source", notFound(err))
}

// ListSources lists sources of the workspace.
func (s *PG) ListSources(ctx context.Context, ws string) ([]Source, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, workspace_id, name, provider, mode, allowed_scope, created_at FROM sources WHERE workspace_id=$1 ORDER BY name`, ws)
	if err != nil {
		return nil, wrap("list sources", err)
	}
	defer rows.Close()
	out := []Source{}
	for rows.Next() {
		var src Source
		if err := rows.Scan(&src.ID, &src.WorkspaceID, &src.Name, &src.Provider, &src.Mode, &src.AllowedScope, &src.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, src)
	}
	return out, rows.Err()
}

// ---- imports -------------------------------------------------------------------

// CreateImport stores sanitized records.
func (s *PG) CreateImport(ctx context.Context, im Import) (Import, error) {
	im.ID = NewID()
	err := s.pool.QueryRow(ctx, `INSERT INTO imports (id, workspace_id, repository, tf_workspace, plan_hash, format_version, summary, records, coverage)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING created_at`,
		im.ID, im.WorkspaceID, im.Repository, im.TFWorkspace, im.PlanHash, im.FormatVersion, []byte(im.Summary), js(im.Records), js(im.Coverage)).Scan(&im.CreatedAt)
	im.ResourceCount = len(im.Records)
	return im, wrap("create import", err)
}

// GetImport reads an import with its records.
func (s *PG) GetImport(ctx context.Context, ws, id string) (Import, error) {
	var im Import
	var recs, cov []byte
	err := s.pool.QueryRow(ctx, `SELECT id, workspace_id, repository, tf_workspace, plan_hash, format_version, summary, records, coverage, created_at FROM imports WHERE workspace_id=$1 AND id=$2`, ws, id).
		Scan(&im.ID, &im.WorkspaceID, &im.Repository, &im.TFWorkspace, &im.PlanHash, &im.FormatVersion, &im.Summary, &recs, &cov, &im.CreatedAt)
	if err != nil {
		return Import{}, wrap("get import", notFound(err))
	}
	if err := json.Unmarshal(recs, &im.Records); err != nil {
		return Import{}, err
	}
	_ = json.Unmarshal(cov, &im.Coverage)
	im.ResourceCount = len(im.Records)
	return im, nil
}

// ---- retention -----------------------------------------------------------------

// PurgeOlderThan deletes scans (and their snapshots) finished before cutoff,
// plus old audit events and imports. Returns the number of scans removed.
func (s *PG) PurgeOlderThan(ctx context.Context, cutoff time.Time) (int64, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }() // no-op after Commit
	if _, err := tx.Exec(ctx, `SET LOCAL cspm.retention = 'on'`); err != nil {
		return 0, err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM drift_comparisons WHERE created_at < $1`, cutoff); err != nil {
		return 0, err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM jobs WHERE state IN ('done','failed','cancelled') AND updated_at < $1`, cutoff); err != nil {
		return 0, err
	}
	// Snapshots referenced by recent drift comparisons are kept by the FK; delete the rest.
	if _, err := tx.Exec(ctx, `DELETE FROM snapshots s USING scans sc WHERE s.scan_id = sc.id AND sc.finished_at < $1
		AND NOT EXISTS (SELECT 1 FROM drift_comparisons d WHERE d.baseline_snapshot_id = s.id OR d.observed_snapshot_id = s.id)`, cutoff); err != nil {
		return 0, err
	}
	tag, err := tx.Exec(ctx, `DELETE FROM scans sc WHERE sc.finished_at < $1 AND NOT EXISTS (SELECT 1 FROM snapshots s WHERE s.scan_id = sc.id)`, cutoff)
	if err != nil {
		return 0, err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM imports i WHERE i.created_at < $1 AND NOT EXISTS (SELECT 1 FROM scans sc WHERE sc.import_id = i.id)`, cutoff); err != nil {
		return 0, err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM audit_events WHERE at < $1`, cutoff.Add(-60*24*time.Hour)); err != nil {
		return 0, err
	}
	return tag.RowsAffected(), tx.Commit(ctx)
}

// ---- catalog --------------------------------------------------------------------

// CatalogRow is one catalog entry.
type CatalogRow struct {
	PolicyID        string
	Version         int
	Severity        string
	Title           string
	Level           string
	ApplicableTypes []string
	Checksum        string
}

// SyncCatalog records the bundle versions in use (idempotent).
func (s *PG) SyncCatalog(ctx context.Context, rows []CatalogRow) error {
	batch := &pgx.Batch{}
	for _, r := range rows {
		batch.Queue(`INSERT INTO policy_catalog (policy_id, version, severity, title, level, applicable_types, checksum) VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT DO NOTHING`,
			r.PolicyID, r.Version, r.Severity, r.Title, r.Level, r.ApplicableTypes, r.Checksum)
	}
	return wrap("sync catalog", s.pool.SendBatch(ctx, batch).Close())
}

// statusOf parses a stored status.
func statusOf(s string) domain.ScanStatus { return domain.ScanStatus(s) }
