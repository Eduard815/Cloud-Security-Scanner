// Package store persists everything in PostgreSQL: the job queue (lease +
// fencing token), immutable snapshots, findings, graph results, drift,
// proposals and the audit log. Every query is parameterized and scoped to a
// workspace.
package store

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"cloud-security-scanner/internal/domain"
	"cloud-security-scanner/internal/redact"
)

// DefaultWorkspace is created by the first migration.
const DefaultWorkspace = "00000000-0000-0000-0000-000000000001"

// Errors mapped to HTTP statuses by the API.
var (
	ErrNotFound         = redact.NewSafe("NOT_FOUND", "resource not found", false, nil)
	ErrConflict         = redact.NewSafe("CONFLICT", "conflicting request", false, nil)
	ErrIdempotencyReuse = redact.NewSafe("IDEMPOTENCY_KEY_REUSED", "idempotency key already used with a different request", false, nil)
	ErrSourceBusy       = redact.NewSafe("SOURCE_BUSY", "a scan for this source is already queued or running", true, nil)
	ErrLeaseLost        = redact.NewSafe("LEASE_LOST", "job lease lost; a newer attempt owns the job", false, nil)
	ErrCancelled        = redact.NewSafe("CANCELLED", "scan cancelled", false, nil)
	ErrProposalChanged  = redact.NewSafe("PROPOSAL_CHANGED", "the proposal changed since it was read; reload it", false, nil)
)

// Principal is an authenticated caller.
type Principal struct {
	WorkspaceID string `json:"workspace_id"`
	Role        string `json:"role"` // viewer | operator | mcp
	TokenID     string `json:"token_id"`
	Name        string `json:"name"`
}

// CanWrite reports whether the principal may perform write operations.
func (p Principal) CanWrite() bool { return p.Role == "operator" }

// Source is a configured scan target. It never contains secrets.
type Source struct {
	ID           string          `json:"id"`
	WorkspaceID  string          `json:"-"`
	Name         string          `json:"name"`
	Provider     string          `json:"provider"`
	Mode         string          `json:"mode"`
	AllowedScope json.RawMessage `json:"allowed_scope"`
	CreatedAt    time.Time       `json:"created_at"`
}

// Import is a sanitized Terraform plan import.
type Import struct {
	ID            string             `json:"id"`
	WorkspaceID   string             `json:"-"`
	Repository    string             `json:"repository"`
	TFWorkspace   string             `json:"tf_workspace"`
	PlanHash      string             `json:"plan_hash"`
	FormatVersion string             `json:"format_version"`
	Summary       json.RawMessage    `json:"summary"`
	Records       []domain.RawRecord `json:"-"`
	Coverage      domain.Coverage    `json:"coverage"`
	ResourceCount int                `json:"resource_count"`
	CreatedAt     time.Time          `json:"created_at"`
}

// Scan is a scan request and its lifecycle.
type Scan struct {
	ID              string            `json:"id"`
	WorkspaceID     string            `json:"-"`
	SourceID        string            `json:"source_id"`
	ImportID        string            `json:"import_id,omitempty"`
	Status          domain.ScanStatus `json:"status"`
	Phase           string            `json:"phase"`
	Scope           json.RawMessage   `json:"scope"`
	ScopeHash       string            `json:"scope_hash"`
	RequestHash     string            `json:"-"`
	PolicyVersion   string            `json:"policy_version"`
	IdempotencyKey  string            `json:"-"`
	CancelRequested bool              `json:"cancel_requested"`
	ErrorCode       string            `json:"error_code,omitempty"`
	ErrorMessage    string            `json:"error_message,omitempty"`
	SnapshotID      string            `json:"snapshot_id,omitempty"`
	GraphState      domain.GraphState `json:"graph_state"`
	Counts          json.RawMessage   `json:"counts"`
	Coverage        domain.Coverage   `json:"coverage"`
	CreatedAt       time.Time         `json:"created_at"`
	StartedAt       *time.Time        `json:"started_at,omitempty"`
	FinishedAt      *time.Time        `json:"finished_at,omitempty"`
}

// Job is a claimed unit of work. FencingToken must accompany every write.
type Job struct {
	ID           string
	WorkspaceID  string
	Kind         string
	RefID        string
	SourceID     string
	Attempt      int
	MaxAttempts  int
	FencingToken int64
	LeaseOwner   string
	Deadline     time.Duration
}

// Page is a cursor-paginated list.
type Page[T any] struct {
	Items      []T    `json:"items"`
	NextCursor string `json:"next_cursor,omitempty"`
}

// ProposalRecord stores a remediation proposal document.
type ProposalRecord struct {
	ID          string          `json:"id"`
	WorkspaceID string          `json:"-"`
	FindingID   string          `json:"finding_id"`
	Document    json.RawMessage `json:"document"`
	State       string          `json:"state"`
	PatchHash   string          `json:"patch_hash"`
	BaseSHA     string          `json:"base_sha"`
	Repository  string          `json:"repository"`
	CreatedAt   time.Time       `json:"created_at"`
	UpdatedAt   time.Time       `json:"updated_at"`
}

// NewID returns a random UUIDv4.
func NewID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

// ValidID reports whether s is a canonical UUID.
func ValidID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, c := range s {
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
				return false
			}
		}
	}
	return true
}

// cursor is opaque to clients: base64url(JSON).
type cursor struct {
	S string    `json:"s,omitempty"`
	N int       `json:"n,omitempty"`
	T time.Time `json:"t,omitempty"`
}

func encodeCursor(c cursor) string {
	b, _ := json.Marshal(c)
	return base64.RawURLEncoding.EncodeToString(b)
}

// ErrBadCursor is a 400.
var ErrBadCursor = redact.NewSafe("INVALID_CURSOR", "cursor is not valid", false, nil)

func decodeCursor(s string) (cursor, error) {
	var c cursor
	if s == "" {
		return c, nil
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(b) > 2048 {
		return c, ErrBadCursor
	}
	if err := json.Unmarshal(b, &c); err != nil {
		return c, ErrBadCursor
	}
	return c, nil
}

func clampLimit(n int) int {
	if n < 1 {
		return 50
	}
	if n > 100 {
		return 100
	}
	return n
}

func wrap(op string, err error) error {
	if err == nil {
		return nil
	}
	var se *redact.SafeError
	if errors.As(err, &se) {
		return err
	}
	return fmt.Errorf("store %s: %w", op, err)
}
