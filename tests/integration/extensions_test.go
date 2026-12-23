//go:build integration

package integration

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cloud-security-scanner/internal/domain"
	"cloud-security-scanner/internal/service"
	"cloud-security-scanner/internal/store"
)

// E1/E2 through the real store, API, worker and MCP read model: a Kubernetes
// manifest import and an Azure DEMO source in the same workspace.
func TestKubernetesAndAzureSourcesEndToEnd(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	p := store.Principal{WorkspaceID: store.DefaultWorkspace, Role: "operator", Name: "it"}
	suffix := store.NewID()[:8]

	// Kubernetes OFFLINE: import manifests through the API (YAML body, validated against OpenAPI).
	k8s, err := e.svc.CreateSource(ctx, p, service.CreateSourceRequest{Name: "k8s-" + suffix, Provider: "kubernetes", Mode: "OFFLINE",
		Scope: json.RawMessage(`{"repository":"lab/goat","workspace":"` + suffix + `"}`)})
	if err != nil {
		t.Fatal(err)
	}
	yamlDoc, err := os.ReadFile(filepath.Join(repo, "internal", "collect", "k8s", "testdata", "manifests", "app.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	code, body := e.call(t, "POST", "/api/v1/imports/kubernetes?repository=lab/goat&workspace="+suffix, "/api/v1/imports/kubernetes", yamlDoc,
		map[string]string{"Content-Type": "application/yaml"})
	if code != http.StatusCreated {
		t.Fatalf("import: %d %s", code, truncate(body))
	}
	im := decodeJSON[map[string]any](t, body)
	if im["format_version"] != service.ManifestsFormat {
		t.Fatalf("format: %v", im["format_version"])
	}
	if code, _ := e.call(t, "POST", "/api/v1/imports/kubernetes?repository=lab/goat&workspace="+suffix, "/api/v1/imports/kubernetes", yamlDoc,
		map[string]string{"Content-Type": "application/json"}); code != http.StatusBadRequest {
		t.Fatalf("wrong media type must be 400, got %d", code)
	}
	// A manifest import cannot feed a Terraform source, and the other way round.
	tf, err := e.svc.CreateSource(ctx, p, service.CreateSourceRequest{Name: "tf-" + suffix, Provider: "terraform", Mode: "OFFLINE",
		Scope: json.RawMessage(`{"repository":"lab/x","workspace":"default"}`)})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.svc.CreateScan(ctx, p, service.CreateScanRequest{SourceID: tf.ID, ImportID: im["import_id"].(string)}, store.NewID()); err == nil {
		t.Fatal("a terraform source accepted a kubernetes import")
	}

	azure, err := e.svc.CreateSource(ctx, p, service.CreateSourceRequest{Name: "az-" + suffix, Provider: "azure", Mode: "DEMO",
		Scope: json.RawMessage(`{"subscriptions":["00000000-0000-4000-8000-0000000000e2"]}`)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.CreateSource(ctx, p, service.CreateSourceRequest{Name: "k8s-bad-" + suffix, Provider: "kubernetes", Mode: "LIVE",
		Scope: json.RawMessage(`{"context":"kind-lab","namespaces":["Bad_NS"]}`)}); err == nil {
		t.Fatal("invalid namespace accepted")
	}

	get := func(id string) store.Scan { sc, _ := e.st.GetScan(ctx, p.WorkspaceID, id); return sc }
	s1, _, err := e.svc.CreateScan(ctx, p, service.CreateScanRequest{SourceID: k8s.ID, ImportID: im["import_id"].(string)}, store.NewID())
	if err != nil {
		t.Fatal(err)
	}
	e.drain(t, func() bool { return get(s1.ID).GraphState == domain.GraphReady })
	// The Azure scan runs last: reads about Kubernetes objects must still use the Kubernetes snapshot.
	s2, _, err := e.svc.CreateScan(ctx, p, service.CreateScanRequest{SourceID: azure.ID}, store.NewID())
	if err != nil {
		t.Fatal(err)
	}
	e.drain(t, func() bool { return get(s2.ID).GraphState == domain.GraphReady })
	if a, b := get(s1.ID), get(s2.ID); a.Status != domain.ScanCompleted || b.Status != domain.ScanCompleted {
		t.Fatalf("scan states: k8s %s (%s), azure %s (%s)", a.Status, a.ErrorCode, b.Status, b.ErrorCode)
	}

	mcpP := store.Principal{WorkspaceID: store.DefaultWorkspace, Role: "mcp", Name: "ir"}
	wl := "kubernetes:lab/goat/" + suffix + ":shop:k8s.workload:Deployment/web"
	fr, err := e.svc.ListFindingsFor(ctx, mcpP, wl)
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]bool{}
	for _, f := range fr.Findings {
		ids[f.PolicyID] = true
	}
	if fr.Snapshot.ScanID != s1.ID || !ids["K8S-01"] || !ids["K8S-05"] || !ids["K8S-06"] {
		t.Fatalf("workload findings must come from the Kubernetes snapshot: scan %s, findings %v", fr.Snapshot.ScanID, ids)
	}
	ex, err := e.svc.ResourceExposure(ctx, mcpP, wl)
	if err != nil {
		t.Fatal(err)
	}
	if ex.Exposed != "unknown" || len(ex.Relations) == 0 || ex.Relations[0].State != domain.RelInferred {
		t.Fatalf("NodePort exposure is INFERRED (reported as unknown, not yes): %+v", ex)
	}
	vm := "azure:00000000-0000-4000-8000-0000000000e2:westeurope:azure.compute.vm:/subscriptions/00000000-0000-4000-8000-0000000000e2/resourcegroups/rg-app/providers/microsoft.compute/virtualmachines/jump-vm"
	vf, err := e.svc.ListFindingsFor(ctx, mcpP, vm)
	if err != nil {
		t.Fatal(err)
	}
	if vf.Snapshot.ScanID != s2.ID || len(vf.Findings) == 0 {
		t.Fatalf("azure findings: %+v", vf)
	}
	cov, err := e.svc.Coverage(ctx, mcpP, "manifests:")
	if err != nil {
		t.Fatal(err)
	}
	if cov.Snapshot.ScanID != s1.ID || len(cov.Entries) == 0 {
		t.Fatalf("manifest coverage must come from the Kubernetes snapshot: %+v", cov.Snapshot)
	}
	ch, err := e.svc.ConfigChanges(ctx, mcpP, wl)
	if err != nil {
		t.Fatal(err)
	}
	if ch.Status != "insufficient_history" {
		t.Fatalf("one Kubernetes snapshot only: %s (an Azure snapshot must not count as history)", ch.Status)
	}

	// The findings API serves the same data (contract-validated).
	code, body = e.call(t, "GET", "/api/v1/scans/"+s1.ID+"/findings?limit=50", "/api/v1/scans/{id}/findings", nil, nil)
	if code != 200 || !strings.Contains(string(body), "K8S-07") {
		t.Fatalf("findings API: %d %s", code, truncate(body))
	}
}
