// Package mcpserver exposes five read-only tools over MCP (stdio) for AI
// agents. Calls go through the service layer, work on the
// latest complete snapshot and flag PARTIAL data, are authenticated with a
// dedicated workspace-scoped token, rate-limited, size-limited, redacted and
// audited. There is no write tool.
package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"unicode"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/time/rate"

	"cloud-security-scanner/internal/redact"
	"cloud-security-scanner/internal/service"
	"cloud-security-scanner/internal/store"
	"cloud-security-scanner/internal/telemetry"
)

// Reader is the service subset used by the tools.
type Reader interface {
	ListFindingsFor(ctx context.Context, p store.Principal, key string) (service.FindingsResult, error)
	PotentialPaths(ctx context.Context, p store.Principal, key string) (service.PathsResult, error)
	ResourceExposure(ctx context.Context, p store.Principal, key string) (service.ExposureResult, error)
	ConfigChanges(ctx context.Context, p store.Principal, key string) (service.ChangesResult, error)
	Coverage(ctx context.Context, p store.Principal, scope string) (service.CoverageResult, error)
}

// Auditor records every call.
type Auditor interface {
	Audit(ctx context.Context, ws, actor, action, target string, details map[string]any, requestID string) error
}

// Server wires the tools.
type Server struct {
	Reader    Reader
	Audit     Auditor
	Principal *store.Principal // nil: the token was missing or invalid; every call is rejected
	Limiter   *rate.Limiter
	Metrics   *telemetry.Metrics
	MaxBytes  int
	Version   string
}

// ResourceIn identifies one resource.
type ResourceIn struct {
	ResourceKey string `json:"resource_key" jsonschema:"canonical resource key, for example aws:111122223333:eu-central-1:aws.s3.bucket:my-bucket"`
}

// ScopeIn filters coverage.
type ScopeIn struct {
	Scope string `json:"scope,omitempty" jsonschema:"collector prefix such as aws.s3 or aws.iam; empty for every collector"`
}

// Output is the redacted JSON object returned by every tool.
type Output map[string]any

// Errors returned to the agent.
var (
	ErrUnauthenticated = errors.New("unauthenticated: a valid CSPM MCP token for this workspace is required")
	ErrRateLimited     = errors.New("rate limited: retry later")
	ErrBadKey          = errors.New("invalid resource_key")
	ErrTooLarge        = errors.New("result exceeds the size limit; narrow the query")
)

// ToolNames lists the tools (all read-only).
var ToolNames = []string{"list_findings", "get_potential_paths", "get_resource_exposure", "get_config_changes", "get_coverage"}

// New builds the MCP server.
func (s *Server) New() *mcp.Server {
	if s.MaxBytes <= 0 {
		s.MaxBytes = 64 << 10
	}
	if s.Limiter == nil {
		s.Limiter = rate.NewLimiter(5, 10)
	}
	srv := mcp.NewServer(&mcp.Implementation{Name: "cspm-readonly", Version: s.Version}, nil)
	ro := &mcp.ToolAnnotations{ReadOnlyHint: true, IdempotentHint: true, DestructiveHint: boolPtr(false), OpenWorldHint: boolPtr(false)}
	mcp.AddTool(srv, &mcp.Tool{Name: "list_findings", Annotations: ro,
		Description: "Active findings of one resource in the latest complete snapshot, with severity, priority, confidence and redacted evidence."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in ResourceIn) (*mcp.CallToolResult, Output, error) {
			return s.run(ctx, "list_findings", in.ResourceKey, func(p store.Principal) (any, error) { return s.Reader.ListFindingsFor(ctx, p, in.ResourceKey) })
		})
	mcp.AddTool(srv, &mcp.Tool{Name: "get_potential_paths", Annotations: ro,
		Description: "Potential paths (defensive configuration analysis, not demonstrated access) that cross the resource, with the state of each relation."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in ResourceIn) (*mcp.CallToolResult, Output, error) {
			return s.run(ctx, "get_potential_paths", in.ResourceKey, func(p store.Principal) (any, error) { return s.Reader.PotentialPaths(ctx, p, in.ResourceKey) })
		})
	mcp.AddTool(srv, &mcp.Tool{Name: "get_resource_exposure", Annotations: ro,
		Description: "Whether the resource is exposed according to configuration, and on which evidence."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in ResourceIn) (*mcp.CallToolResult, Output, error) {
			return s.run(ctx, "get_resource_exposure", in.ResourceKey, func(p store.Principal) (any, error) { return s.Reader.ResourceExposure(ctx, p, in.ResourceKey) })
		})
	mcp.AddTool(srv, &mcp.Tool{Name: "get_config_changes", Annotations: ro,
		Description: "Configuration changes of the resource between the last two complete scans."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in ResourceIn) (*mcp.CallToolResult, Output, error) {
			return s.run(ctx, "get_config_changes", in.ResourceKey, func(p store.Principal) (any, error) { return s.Reader.ConfigChanges(ctx, p, in.ResourceKey) })
		})
	mcp.AddTool(srv, &mcp.Tool{Name: "get_coverage", Annotations: ro,
		Description: "What the scanner could and could not read (per collector and region). Unread areas are unknown, not safe."},
		func(ctx context.Context, _ *mcp.CallToolRequest, in ScopeIn) (*mcp.CallToolResult, Output, error) {
			return s.run(ctx, "get_coverage", "scope:"+in.Scope, func(p store.Principal) (any, error) {
				if len(in.Scope) > 64 {
					return nil, ErrBadKey
				}
				return s.Reader.Coverage(ctx, p, in.Scope)
			})
		})
	return srv
}

func boolPtr(b bool) *bool { return &b }

// run applies auth, validation, rate limit, redaction, size limit, metrics and audit.
func (s *Server) run(ctx context.Context, tool, target string, call func(store.Principal) (any, error)) (*mcp.CallToolResult, Output, error) {
	status := "ok"
	defer func() {
		if s.Metrics != nil {
			s.Metrics.MCPRequests.WithLabelValues(tool, status).Inc()
		}
	}()
	if s.Principal == nil {
		status = "unauthenticated"
		return nil, nil, ErrUnauthenticated
	}
	p := *s.Principal
	audit := func(st string) {
		if s.Audit != nil {
			_ = s.Audit.Audit(ctx, p.WorkspaceID, "mcp:"+p.Name, "mcp."+tool, redact.Truncate(target, 512), map[string]any{"status": st}, "")
		}
	}
	if !s.Limiter.Allow() {
		status = "rate_limited"
		audit(status)
		return nil, nil, ErrRateLimited
	}
	if !strings.HasPrefix(target, "scope:") && !validKey(target) {
		status = "invalid"
		audit(status)
		return nil, nil, ErrBadKey
	}
	res, err := call(p)
	if err != nil {
		status = "error"
		audit(status)
		switch {
		case errors.Is(err, store.ErrNotFound):
			return nil, nil, errors.New("resource not found in the latest snapshot")
		case errors.Is(err, service.ErrNoSnapshot):
			return nil, nil, errors.New("no published snapshot yet; run a scan first")
		case errors.Is(err, ErrBadKey):
			return nil, nil, err
		}
		return nil, nil, errors.New(redact.ErrorMessage(err))
	}
	out, err := sanitize(res, s.MaxBytes)
	if err != nil {
		status = "too_large"
		audit(status)
		return nil, nil, err
	}
	audit(status)
	return nil, out, nil
}

// sanitize converts to generic JSON, masks secrets everywhere and bounds the size.
func sanitize(v any, max int) (Output, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var generic map[string]any
	if err := json.Unmarshal(b, &generic); err != nil {
		return nil, err
	}
	clean, _ := redact.Value(generic).(map[string]any)
	b, _ = json.Marshal(clean)
	if len(b) > max {
		return nil, ErrTooLarge
	}
	return Output(clean), nil
}

func validKey(k string) bool {
	if k == "" || len(k) > 512 {
		return false
	}
	for _, r := range k {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}
