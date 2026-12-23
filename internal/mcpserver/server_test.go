package mcpserver

// Contract tests over the MCP in-memory transport with a fake Reader. The
// PostgreSQL-backed Reader is covered by tests/integration.

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/time/rate"

	"cloud-security-scanner/internal/domain"
	"cloud-security-scanner/internal/paths"
	"cloud-security-scanner/internal/service"
	"cloud-security-scanner/internal/store"
)

type fakeReader struct{}

var snap = service.SnapshotRef{SnapshotID: "s1", ScanID: "c1", Partial: true, PublishedAt: time.Unix(0, 0).UTC(), Note: "partial"}

func (fakeReader) ListFindingsFor(_ context.Context, _ store.Principal, key string) (service.FindingsResult, error) {
	if key == "missing" {
		return service.FindingsResult{}, store.ErrNotFound
	}
	return service.FindingsResult{Snapshot: snap, ResourceKey: key, Findings: []service.FindingSummary{{PolicyID: "S3-01", Severity: domain.SeverityHigh,
		Evidence: map[string]any{"values": map[string]any{"note": "leaked AKIAABCDEFGHIJKLMNOP"}}}}}, nil
}
func (fakeReader) PotentialPaths(_ context.Context, _ store.Principal, key string) (service.PathsResult, error) {
	return service.PathsResult{Snapshot: snap, GraphState: domain.GraphReady, Paths: []paths.Path{{ID: "p1", NodeKeys: []string{"external", key},
		RelationKinds: []string{"EXPOSED_TO"}, States: []domain.RelationState{domain.RelObserved}, Confidence: domain.ConfidenceHigh}}, Disclaimer: paths.Disclaimer}, nil
}
func (fakeReader) ResourceExposure(_ context.Context, _ store.Principal, key string) (service.ExposureResult, error) {
	return service.ExposureResult{Snapshot: snap, ResourceKey: key, Exposed: "unknown"}, nil
}
func (fakeReader) ConfigChanges(_ context.Context, _ store.Principal, key string) (service.ChangesResult, error) {
	return service.ChangesResult{ResourceKey: key, Status: "insufficient_history", Changes: []service.FieldChange{}}, nil
}
func (fakeReader) Coverage(_ context.Context, _ store.Principal, scope string) (service.CoverageResult, error) {
	big := domain.Coverage{}
	if scope == "huge" {
		for i := 0; i < 5000; i++ {
			big = append(big, domain.CoverageEntry{Collector: "aws.s3", Region: "r", Detail: strings.Repeat("x", 50)})
		}
	}
	return service.CoverageResult{Snapshot: snap, Scope: scope, Entries: big}, nil
}

type audits struct{ n int }

func (a *audits) Audit(context.Context, string, string, string, string, map[string]any, string) error {
	a.n++
	return nil
}

func connect(t *testing.T, s *Server) *mcp.ClientSession {
	t.Helper()
	ct, st := mcp.NewInMemoryTransports()
	ctx := context.Background()
	if _, err := s.New().Connect(ctx, st, nil); err != nil {
		t.Fatal(err)
	}
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "0"}, nil).Connect(ctx, ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cs.Close() })
	return cs
}

func call(t *testing.T, cs *mcp.ClientSession, tool string, args map[string]any) (*mcp.CallToolResult, string) {
	t.Helper()
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: tool, Arguments: args})
	if err != nil {
		t.Fatalf("%s: %v", tool, err)
	}
	var b strings.Builder
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			b.WriteString(tc.Text)
		}
	}
	return res, b.String()
}

func principalFor() *store.Principal {
	return &store.Principal{WorkspaceID: store.DefaultWorkspace, Role: "mcp", Name: "mcp-agents", TokenID: "t1"}
}

func TestOnlyFiveReadOnlyTools(t *testing.T) {
	cs := connect(t, &Server{Reader: fakeReader{}, Principal: principalFor()})
	tools, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(tools.Tools) != 5 {
		t.Fatalf("want 5 tools, got %d", len(tools.Tools))
	}
	for _, tl := range tools.Tools {
		if tl.Annotations == nil || !tl.Annotations.ReadOnlyHint {
			t.Errorf("%s must be read-only", tl.Name)
		}
	}
}

func TestContractOfEveryTool(t *testing.T) {
	a := &audits{}
	cs := connect(t, &Server{Reader: fakeReader{}, Principal: principalFor(), Audit: a})
	key := "aws:111122223333:eu-central-1:aws.s3.bucket:data"
	for _, tool := range []string{"list_findings", "get_potential_paths", "get_resource_exposure", "get_config_changes"} {
		res, text := call(t, cs, tool, map[string]any{"resource_key": key})
		if res.IsError {
			t.Fatalf("%s returned error: %s", tool, text)
		}
		var out map[string]any
		if err := json.Unmarshal([]byte(text), &out); err != nil {
			t.Fatalf("%s: output is not JSON: %v", tool, err)
		}
		if tool != "get_config_changes" {
			if snap, ok := out["snapshot"].(map[string]any); !ok || snap["partial"] != true {
				t.Errorf("%s must flag PARTIAL snapshots: %v", tool, out["snapshot"])
			}
		}
	}
	res, text := call(t, cs, "get_coverage", map[string]any{"scope": "aws.s3"})
	if res.IsError {
		t.Fatal(text)
	}
	if a.n != 5 {
		t.Errorf("every call must be audited, got %d", a.n)
	}
}

func TestOutputsAreRedacted(t *testing.T) {
	cs := connect(t, &Server{Reader: fakeReader{}, Principal: principalFor()})
	_, text := call(t, cs, "list_findings", map[string]any{"resource_key": "k"})
	if strings.Contains(text, "AKIAABCDEFGHIJKLMNOP") {
		t.Fatal("secret leaked through MCP output")
	}
}

func TestUnauthenticatedCallRejected(t *testing.T) {
	a := &audits{}
	cs := connect(t, &Server{Reader: fakeReader{}, Principal: nil, Audit: a})
	res, text := call(t, cs, "list_findings", map[string]any{"resource_key": "k"})
	if !res.IsError || !strings.Contains(text, "unauthenticated") {
		t.Fatalf("unauthenticated call must be rejected, got %v %q", res.IsError, text)
	}
}

func TestLimits(t *testing.T) {
	cs := connect(t, &Server{Reader: fakeReader{}, Principal: principalFor(), MaxBytes: 4096})
	if res, _ := call(t, cs, "get_coverage", map[string]any{"scope": "huge"}); !res.IsError {
		t.Error("oversized result must be refused")
	}
	if res, _ := call(t, cs, "list_findings", map[string]any{"resource_key": strings.Repeat("k", 600)}); !res.IsError {
		t.Error("oversized key must be refused")
	}
	if res, _ := call(t, cs, "list_findings", map[string]any{"resource_key": "missing"}); !res.IsError {
		t.Error("missing resource must be an error result")
	}
	cs2 := connect(t, &Server{Reader: fakeReader{}, Principal: principalFor(), Limiter: rate.NewLimiter(0, 1)})
	call(t, cs2, "get_coverage", map[string]any{})
	if res, text := call(t, cs2, "get_coverage", map[string]any{}); !res.IsError || !strings.Contains(text, "rate") {
		t.Errorf("rate limit must apply: %q", text)
	}
}
