package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cloud-security-scanner/internal/policy"
)

func repoPath(p ...string) string { return filepath.Join(append([]string{"..", ".."}, p...)...) }

func TestPublishedCatalogIsCurrent(t *testing.T) {
	eng, err := policy.NewDefault(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want, _ := json.MarshalIndent(CatalogDoc(eng), "", "  ")
	got, err := os.ReadFile(repoPath("policies", "catalog", "catalog.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(got)) != strings.TrimSpace(string(want)) {
		t.Fatal("policies/catalog/catalog.json is stale: run `go run ./cmd/cspm catalog --format json > policies/catalog/catalog.json`")
	}
}

func TestScanCommandIsReproducibleAndSanitized(t *testing.T) {
	args := []string{"scan", "--fixture", repoPath("lab", "fixtures", "terraform", "golden-web.plan.json"), "--workspace", "lab/golden-web", "--at", "2026-12-01T10:00:00Z"}
	var a, b, errOut bytes.Buffer
	if code := run(context.Background(), args, &a, &errOut); code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	if code := run(context.Background(), args, &b, &errOut); code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	if a.String() != b.String() {
		t.Fatal("same input and --at must give identical output")
	}
	if strings.Contains(a.String(), "CSPM-CANARY") || strings.Contains(a.String(), "user_data") {
		t.Fatal("sanitized output contains a secret or a non-allow-listed attribute")
	}
	var out map[string]any
	if err := json.Unmarshal(a.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out["status"] != "COMPLETED" {
		t.Fatalf("status %v", out["status"])
	}
}

func TestRejectsUnknownFixtures(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run(context.Background(), []string{"scan", "--fixture", repoPath("lab", "fixtures", "terraform", "hostile-deep.plan.json")}, &out, &errOut); code == 0 {
		t.Fatal("hostile plan must be refused")
	}
	if code := run(context.Background(), []string{"nope"}, &out, &errOut); code != 2 {
		t.Fatal("unknown command must exit 2")
	}
}
