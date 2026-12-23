//go:build integration

package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cloud-security-scanner/internal/api"
	"cloud-security-scanner/internal/auth"
	"cloud-security-scanner/internal/config"
	"cloud-security-scanner/internal/contract"
	"cloud-security-scanner/internal/domain"
	"cloud-security-scanner/internal/policy"
	"cloud-security-scanner/internal/service"
	"cloud-security-scanner/internal/store"
	"cloud-security-scanner/internal/telemetry"
	"cloud-security-scanner/internal/worker"
)

var repo = filepath.Join("..", "..")

type env struct {
	st    *store.PG
	svc   *service.Service
	srv   *httptest.Server
	w     *worker.Worker
	spec  *contract.Spec
	token string
}

func setup(t *testing.T) *env {
	t.Helper()
	needDocker(t)
	ctx := context.Background()
	st, err := store.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	eng, err := policy.NewDefault(ctx)
	if err != nil {
		t.Fatal(err)
	}
	base, _ := config.DefaultBaseline()
	proc := &config.Process{RetentionDays: 30}
	svc := &service.Service{Store: st, Engine: eng, Baseline: base, Proc: proc}
	tok := auth.NewToken("it")
	if _, err := st.CreateToken(ctx, store.DefaultWorkspace, "it-"+tok[:12], "operator", auth.Hash(tok), nil); err != nil {
		t.Fatal(err)
	}
	s := &api.Server{Svc: svc, Tokens: st, Sessions: auth.NewSessions(time.Hour, false), Metrics: telemetry.NewMetrics(), Log: quiet, Ready: st.Ping}
	srv := httptest.NewServer(s.Routes())
	t.Cleanup(srv.Close)
	sp, err := contract.Load(filepath.Join(repo, "api", "openapi.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	w := &worker.Worker{Store: st, Svc: svc, Engine: eng, Baseline: base, Metrics: telemetry.NewMetrics(), Log: quiet, ID: "it-worker", Slots: 2, Lease: 5 * time.Second, Poll: 50 * time.Millisecond}
	return &env{st: st, svc: svc, srv: srv, w: w, spec: sp, token: tok}
}

// call performs a request and validates the JSON response against OpenAPI.
func (e *env) call(t *testing.T, method, path, pattern string, body any, hdr map[string]string) (int, []byte) {
	t.Helper()
	var rd io.Reader
	if b, ok := body.([]byte); ok {
		rd = bytes.NewReader(b)
	} else if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, e.srv.URL+path, rd)
	req.Header.Set("Authorization", "Bearer "+e.token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	if pattern != "" && strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json") {
		if err := e.spec.Validate(method, pattern, resp.StatusCode, out); err != nil {
			t.Errorf("contract %s %s: %v\n%s", method, pattern, err, truncate(out))
		}
	}
	return resp.StatusCode, out
}

func truncate(b []byte) string {
	if len(b) > 600 {
		return string(b[:600]) + "…"
	}
	return string(b)
}

// drain runs the worker until no runnable job remains (or timeout).
func (e *env) drain(t *testing.T, until func() bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	done := make(chan struct{})
	go func() { _ = e.w.Run(ctx); close(done) }()
	for ctx.Err() == nil {
		if until() {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	cancel()
	<-done
	if !until() {
		t.Fatal("worker did not reach the expected state in time")
	}
}

func decodeJSON[T any](t *testing.T, b []byte) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatalf("decode: %v: %s", err, truncate(b))
	}
	return v
}

func TestOfflineEndToEnd(t *testing.T) {
	e := setup(t)
	name := "tf-" + store.NewID()[:8]
	code, body := e.call(t, "POST", "/api/v1/sources", "/api/v1/sources", map[string]any{"name": name, "provider": "terraform", "mode": "OFFLINE",
		"scope": map[string]string{"repository": "lab/golden-web", "workspace": "default"}}, nil)
	if code != 201 {
		t.Fatalf("create source: %d %s", code, body)
	}
	src := decodeJSON[store.Source](t, body)

	plan, _ := os.ReadFile(filepath.Join(repo, "lab", "fixtures", "terraform", "golden-web.plan.json"))
	code, body = e.call(t, "POST", "/api/v1/imports/terraform?repository=lab/golden-web&workspace=default", "/api/v1/imports/terraform", plan, nil)
	if code != 201 {
		t.Fatalf("import: %d %s", code, body)
	}
	if bytes.Contains(body, []byte("CSPM-CANARY")) {
		t.Fatal("canary in import response")
	}
	imp := decodeJSON[map[string]any](t, body)

	key := "idem-" + store.NewID()
	req := map[string]any{"source_id": src.ID, "import_id": imp["import_id"]}
	code, body = e.call(t, "POST", "/api/v1/scans", "/api/v1/scans", req, map[string]string{"Idempotency-Key": key})
	if code != 202 {
		t.Fatalf("create scan: %d %s", code, body)
	}
	acc := decodeJSON[map[string]any](t, body)
	scanID := acc["scan_id"].(string)
	// Same key, same request: same scan. Same key, other request: 409.
	_, body = e.call(t, "POST", "/api/v1/scans", "/api/v1/scans", req, map[string]string{"Idempotency-Key": key})
	if decodeJSON[map[string]any](t, body)["scan_id"] != scanID {
		t.Fatal("idempotent replay must return the same scan")
	}
	code, _ = e.call(t, "POST", "/api/v1/scans", "/api/v1/scans", map[string]any{"source_id": src.ID, "import_id": store.NewID()}, map[string]string{"Idempotency-Key": key})
	if code != 409 && code != 404 {
		t.Fatalf("reused key with another request: want 409/404, got %d", code)
	}

	scanState := func() store.Scan {
		_, b := e.call(t, "GET", "/api/v1/scans/"+scanID, "/api/v1/scans/{id}", nil, nil)
		return decodeJSON[store.Scan](t, b)
	}
	e.drain(t, func() bool { s := scanState(); return s.Status.Terminal() && s.GraphState == domain.GraphReady })
	sc := scanState()
	if sc.Status != domain.ScanCompleted || sc.SnapshotID == "" {
		t.Fatalf("scan: %+v", sc)
	}

	code, body = e.call(t, "GET", "/api/v1/scans/"+scanID+"/findings?limit=5", "/api/v1/scans/{id}/findings", nil, nil)
	page := decodeJSON[store.Page[domain.Finding]](t, body)
	if code != 200 || len(page.Items) != 5 || page.NextCursor == "" {
		t.Fatalf("findings page: %d %d %q", code, len(page.Items), page.NextCursor)
	}
	total := len(page.Items)
	for cur := page.NextCursor; cur != ""; {
		_, body = e.call(t, "GET", "/api/v1/scans/"+scanID+"/findings?limit=5&cursor="+cur, "/api/v1/scans/{id}/findings", nil, nil)
		p := decodeJSON[store.Page[domain.Finding]](t, body)
		total += len(p.Items)
		cur = p.NextCursor
	}
	if total != 15 {
		t.Fatalf("golden plan has 15 labelled FAILs, API returned %d findings", total)
	}
	e.call(t, "GET", "/api/v1/scans/"+scanID+"/resources?type=aws.s3.bucket", "/api/v1/scans/{id}/resources", nil, nil)
	e.call(t, "GET", "/api/v1/scans/"+scanID+"/gaps", "/api/v1/scans/{id}/gaps", nil, nil)
	e.call(t, "GET", "/api/v1/scans/"+scanID+"/graph?max_nodes=50", "/api/v1/scans/{id}/graph", nil, nil)
	_, body = e.call(t, "GET", "/api/v1/scans/"+scanID+"/paths", "/api/v1/scans/{id}/paths", nil, nil)
	pv := decodeJSON[store.PathsView](t, body)
	if pv.State != domain.GraphReady || len(pv.Paths) != 4 {
		t.Fatalf("paths: state %s, %d paths", pv.State, len(pv.Paths))
	}
	_, body = e.call(t, "GET", "/api/v1/scans/"+scanID+"/choke-points", "/api/v1/scans/{id}/choke-points", nil, nil)
	if !strings.Contains(string(body), "aws_iam_role.web") {
		t.Fatalf("choke point missing: %s", truncate(body))
	}
	_, exportJSON := e.call(t, "GET", "/api/v1/scans/"+scanID+"/export?format=json", "", nil, nil)
	_, exportCSV := e.call(t, "GET", "/api/v1/scans/"+scanID+"/export?format=csv", "", nil, nil)
	for _, b := range [][]byte{exportJSON, exportCSV} {
		if bytes.Contains(b, []byte("CSPM-CANARY")) || bytes.Contains(b, []byte("DB_PASSWORD")) {
			t.Fatal("secret canary in export")
		}
	}

	// Published snapshots are immutable at the database level.
	if _, err := execSQL(context.Background(), `UPDATE resources SET name='x' WHERE snapshot_id=$1`, sc.SnapshotID); err == nil {
		t.Fatal("published snapshot rows must not be updatable")
	}
}

func TestDemoScanDriftAndMCPReads(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	p := store.Principal{WorkspaceID: store.DefaultWorkspace, Role: "operator", Name: "it"}
	tf, err := e.svc.CreateSource(ctx, p, service.CreateSourceRequest{Name: "tf-" + store.NewID()[:8], Provider: "terraform", Mode: "OFFLINE",
		Scope: json.RawMessage(`{"repository":"lab/golden-web","workspace":"default"}`)})
	if err != nil {
		t.Fatal(err)
	}
	f, _ := os.Open(filepath.Join(repo, "lab", "fixtures", "terraform", "golden-web.plan.json"))
	defer f.Close()
	im, err := e.svc.ImportPlan(ctx, p, f, "lab/golden-web", "default")
	if err != nil {
		t.Fatal(err)
	}
	demo, err := e.svc.CreateSource(ctx, p, service.CreateSourceRequest{Name: "demo-" + store.NewID()[:8], Provider: "aws", Mode: "DEMO",
		Scope: json.RawMessage(`{"account_id":"111122223333","regions":["eu-central-1"],"services":[]}`)})
	if err != nil {
		t.Fatal(err)
	}
	s1, _, err := e.svc.CreateScan(ctx, p, service.CreateScanRequest{SourceID: tf.ID, ImportID: im.ID}, store.NewID())
	if err != nil {
		t.Fatal(err)
	}
	s2, _, err := e.svc.CreateScan(ctx, p, service.CreateScanRequest{SourceID: demo.ID}, store.NewID())
	if err != nil {
		t.Fatal(err)
	}
	get := func(id string) store.Scan { sc, _ := e.st.GetScan(ctx, p.WorkspaceID, id); return sc }
	e.drain(t, func() bool {
		a, b := get(s1.ID), get(s2.ID)
		return a.GraphState == domain.GraphReady && b.GraphState == domain.GraphReady
	})
	if st := get(s2.ID).Status; st != domain.ScanPartial {
		t.Fatalf("DEMO fixture has PARTIAL IAM coverage; scan status %s", st)
	}
	// Second DEMO scan: findings PERSISTING, partial scan resolves nothing.
	s3, _, _ := e.svc.CreateScan(ctx, p, service.CreateScanRequest{SourceID: demo.ID}, store.NewID())
	e.drain(t, func() bool { return get(s3.ID).GraphState == domain.GraphReady })
	fp, err := e.st.ListFindings(ctx, p.WorkspaceID, s3.ID, store.FindingFilter{Lifecycle: "NEW"}, "", 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(fp.Items) != 0 {
		t.Fatalf("second scan of unchanged input must have no NEW findings, got %d", len(fp.Items))
	}

	// Drift: confirmed terraform baseline vs DEMO live snapshot.
	id, err := e.svc.CreateDrift(ctx, p, service.DriftRequest{BaselineID: s1.ID, ObservedID: s2.ID, Confirmation: confirmed()})
	if err != nil {
		t.Fatal(err)
	}
	e.drain(t, func() bool {
		d, _ := e.st.GetDrift(ctx, p.WorkspaceID, id)
		return d.Status == "COMPLETED" || d.Status == "FAILED"
	})
	d, _ := e.st.GetDrift(ctx, p.WorkspaceID, id)
	if d.Status != "COMPLETED" || d.Mode != "DRIFT" {
		t.Fatalf("drift: %s %s %s", d.Status, d.Mode, d.ErrorCode)
	}
	found := false
	for _, r := range d.Diffs {
		if r.TFAddress == "aws_s3_bucket.customer_data" && r.FieldPath == "public_access_block.block_public_policy" {
			found = true
			if r.State != "MATCH" {
				t.Errorf("customer_data BPA policy flag: %s", r.State)
			}
		}
	}
	if !found {
		t.Fatal("expected a mapped customer_data comparison")
	}

	// MCP read model through the service layer. The bucket belongs to the DEMO source,
	// whose snapshots are PARTIAL: the answer must come from that source (flagged partial),
	// not from the complete Terraform snapshot of another source.
	mcpP := store.Principal{WorkspaceID: store.DefaultWorkspace, Role: "mcp", Name: "ir"}
	key := "aws:111122223333:eu-central-1:aws.s3.bucket:cspm-lab-customer-data"
	fr, err := e.svc.ListFindingsFor(ctx, mcpP, key)
	if err != nil {
		t.Fatal(err)
	}
	if !fr.Snapshot.Partial || len(fr.Findings) == 0 || fr.Snapshot.ScanID != s3.ID {
		t.Fatalf("findings of the DEMO bucket must come from the latest DEMO snapshot (partial): %+v", fr.Snapshot)
	}
	cov, err := e.svc.Coverage(ctx, mcpP, "aws.iam")
	if err != nil {
		t.Fatal(err)
	}
	if len(cov.Entries) == 0 || cov.Complete {
		t.Fatalf("aws.iam coverage must come from the AWS snapshot and show the DEMO gap: %+v", cov)
	}
	if _, err := e.svc.PotentialPaths(ctx, mcpP, key); err != nil {
		t.Fatal(err)
	}
}

func confirmed() *driftConfirmation {
	return &driftConfirmation{Commit: "4f9d2c1a7b", Workspace: "lab/golden-web/default", AppliedAt: time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC), AccountID: "111122223333"}
}

func TestLeaseExpiryFencesTheOldWorker(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	p := store.Principal{WorkspaceID: store.DefaultWorkspace, Role: "operator", Name: "it"}
	demo, err := e.svc.CreateSource(ctx, p, service.CreateSourceRequest{Name: "lease-" + store.NewID()[:8], Provider: "aws", Mode: "DEMO",
		Scope: json.RawMessage(`{"account_id":"111122223333","regions":["eu-central-1"]}`)})
	if err != nil {
		t.Fatal(err)
	}
	sc, _, err := e.svc.CreateScan(ctx, p, service.CreateScanRequest{SourceID: demo.ID}, store.NewID())
	if err != nil {
		t.Fatal(err)
	}
	var first *store.Job
	for i := 0; i < 50 && first == nil; i++ {
		j, err := e.st.ClaimJob(ctx, "old-worker", []string{"scan"}, 300*time.Millisecond)
		if err != nil {
			t.Fatal(err)
		}
		if j != nil && j.RefID == sc.ID {
			first = j
		}
	}
	if first == nil {
		t.Fatal("could not claim the scan job")
	}
	time.Sleep(600 * time.Millisecond) // lease expires without heartbeat
	var second *store.Job
	for i := 0; i < 50 && second == nil; i++ {
		j, _ := e.st.ClaimJob(ctx, "new-worker", []string{"scan"}, time.Minute)
		if j != nil && j.RefID == sc.ID {
			second = j
		}
	}
	if second == nil || second.FencingToken <= first.FencingToken || second.Attempt != first.Attempt+1 {
		t.Fatalf("reclaim must issue a new attempt and a higher fencing token: %+v %+v", first, second)
	}
	if err := e.st.Heartbeat(ctx, first, time.Minute); !errors.Is(err, store.ErrLeaseLost) {
		t.Fatalf("old worker heartbeat must fail: %v", err)
	}
	full, _ := e.st.GetScan(ctx, p.WorkspaceID, sc.ID)
	if _, err := e.st.StageSnapshot(ctx, first, full, &scanResultEmpty); !errors.Is(err, store.ErrLeaseLost) {
		t.Fatalf("old worker must not stage a snapshot: %v", err)
	}
	if err := e.st.FinishJob(ctx, second); err != nil {
		t.Fatal(err)
	}
}

var scanResultEmpty = scanResult()

func TestCancelBeforeStartPublishesNothing(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	p := store.Principal{WorkspaceID: store.DefaultWorkspace, Role: "operator", Name: "it"}
	demo, _ := e.svc.CreateSource(ctx, p, service.CreateSourceRequest{Name: "cancel-" + store.NewID()[:8], Provider: "aws", Mode: "DEMO",
		Scope: json.RawMessage(`{"account_id":"111122223333","regions":["eu-central-1"]}`)})
	sc, _, _ := e.svc.CreateScan(ctx, p, service.CreateScanRequest{SourceID: demo.ID}, store.NewID())
	got, err := e.svc.CancelScan(ctx, p, sc.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != domain.ScanCancelled || got.SnapshotID != "" {
		t.Fatalf("cancelled scan: %+v", got)
	}
	again, _ := e.svc.CancelScan(ctx, p, sc.ID)
	if again.Status != domain.ScanCancelled {
		t.Fatal("cancel must be idempotent")
	}
}

func TestWorkspaceIsolation(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	other := store.NewID()
	if _, err := execSQL(ctx, `INSERT INTO workspaces (id, name) VALUES ($1, $2)`, other, "other-"+other[:8]); err != nil {
		t.Fatal(err)
	}
	p := store.Principal{WorkspaceID: store.DefaultWorkspace, Role: "operator", Name: "it"}
	demo, _ := e.svc.CreateSource(ctx, p, service.CreateSourceRequest{Name: "iso-" + store.NewID()[:8], Provider: "aws", Mode: "DEMO",
		Scope: json.RawMessage(`{"account_id":"111122223333","regions":["eu-central-1"]}`)})
	sc, _, _ := e.svc.CreateScan(ctx, p, service.CreateScanRequest{SourceID: demo.ID}, store.NewID())
	if _, err := e.st.GetScan(ctx, other, sc.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("another workspace must not see the scan: %v", err)
	}
	if _, err := e.st.GetSource(ctx, other, demo.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("another workspace must not see the source: %v", err)
	}
	q := store.Principal{WorkspaceID: other, Role: "operator", Name: "other"}
	if _, _, err := e.svc.CreateScan(ctx, q, service.CreateScanRequest{SourceID: demo.ID}, store.NewID()); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("scan on a foreign source must be refused: %v", err)
	}
	_, _ = e.svc.CancelScan(ctx, p, sc.ID)
}
