//go:build integration

package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"cloud-security-scanner/internal/remediate"
	"cloud-security-scanner/internal/service"
	"cloud-security-scanner/internal/store"
)

// labClone builds a git repository with the lab Terraform code (one commit) and returns its path and SHA.
func labClone(t *testing.T) (string, string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	src := filepath.Join(repo, "lab", "terraform", "offline-only", "golden-web")
	clone := filepath.Join(t.TempDir(), "golden-web")
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		b, err := os.ReadFile(p) //nolint:gosec // lab files of this repository
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Join(clone, filepath.Dir(rel)), 0o755); err != nil { //nolint:gosec // test directory
			return err
		}
		return os.WriteFile(filepath.Join(clone, rel), b, 0o600)
	})
	if err != nil {
		t.Fatal(err)
	}
	git := func(args ...string) string {
		cmd := exec.Command("git", append([]string{"-C", clone, "-c", "core.autocrlf=false"}, args...)...)
		cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+os.DevNull,
			"GIT_AUTHOR_NAME=it", "GIT_AUTHOR_EMAIL=it@example.invalid", "GIT_COMMITTER_NAME=it", "GIT_COMMITTER_EMAIL=it@example.invalid")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	git("init", "-q")
	git("add", "-A")
	git("commit", "-q", "-m", "lab")
	return clone, git("rev-parse", "HEAD")
}

type proposalView struct {
	State    string `json:"state"`
	Proposal struct {
		Diff         string `json:"diff"`
		PatchHash    string `json:"patch_hash"`
		ErrorCode    string `json:"error_code"`
		ErrorMessage string `json:"error_message"`
		PRRef        string `json:"pr_ref"`
		Steps        []struct {
			Name   string `json:"name"`
			Status string `json:"status"`
			Detail string `json:"detail"`
		} `json:"validation"`
		Files []struct {
			Path string `json:"path"`
		} `json:"files"`
	} `json:"proposal"`
}

// The whole remediation path on PostgreSQL: API → job → worker → git worktree of an
// allowed clone at the base commit → patch → validation → approval bound to the patch
// hash. A commit the clone does not have ends FAILED with its error code visible.
func TestRemediationProposalLifecycle(t *testing.T) {
	e := setup(t)
	clone, sha := labClone(t)
	// With terraform and a provider mirror on this machine, the restricted runner validates
	// and re-plans for real: the proposal must then be VALIDATED, not only INCOMPLETE.
	_, tfErr := exec.LookPath("terraform")
	realTF := tfErr == nil && os.Getenv("CSPM_TF_PROVIDER_MIRROR") != ""
	if realTF {
		e.w.Terraform = remediate.ValidateOptions{ProviderMirror: os.Getenv("CSPM_TF_PROVIDER_MIRROR"), PluginCache: os.Getenv("TF_PLUGIN_CACHE_DIR")}
	}
	expected := "INCOMPLETE" // fmt, validate and re-evaluation SKIPPED without terraform
	if realTF {
		expected = "VALIDATED"
	}
	e.svc.Proc.AllowedRepos = []string{"lab/golden-web"}
	e.svc.Proc.RepoWorktrees = map[string]string{"lab/golden-web": clone}
	ctx := context.Background()
	p := store.Principal{WorkspaceID: store.DefaultWorkspace, Role: "operator", Name: "it"}

	tf, err := e.svc.CreateSource(ctx, p, service.CreateSourceRequest{Name: "tf-rem-" + store.NewID()[:8], Provider: "terraform", Mode: "OFFLINE",
		Scope: json.RawMessage(`{"repository":"lab/golden-web","workspace":"default"}`)})
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(filepath.Join(repo, "lab", "fixtures", "terraform", "golden-web.plan.json"))
	if err != nil {
		t.Fatal(err)
	}
	im, err := e.svc.ImportPlan(ctx, p, f, "lab/golden-web", "default")
	_ = f.Close()
	if err != nil {
		t.Fatal(err)
	}
	sc, _, err := e.svc.CreateScan(ctx, p, service.CreateScanRequest{SourceID: tf.ID, ImportID: im.ID}, store.NewID())
	if err != nil {
		t.Fatal(err)
	}
	e.drain(t, func() bool { s, _ := e.st.GetScan(ctx, p.WorkspaceID, sc.ID); return s.Status == "COMPLETED" })

	_, body := e.call(t, "GET", "/api/v1/scans/"+sc.ID+"/findings?status=active&limit=100", "/api/v1/scans/{id}/findings", nil, nil)
	page := decodeJSON[struct {
		Items []struct {
			ID         string `json:"id"`
			PolicyID   string `json:"policy_id"`
			TemplateID string `json:"remediation_template_id"`
		} `json:"items"`
	}](t, body)
	finding := ""
	for _, it := range page.Items {
		if it.PolicyID == "S3-01" && it.TemplateID == "s3-block-public-access" {
			finding = it.ID
		}
	}
	if finding == "" {
		t.Fatal("the lab plan must yield an S3-01 finding with the s3-block-public-access template")
	}

	type accepted struct {
		ID    string `json:"proposal_id"`
		State string `json:"state"`
	}
	request := map[string]any{"repository": "lab/golden-web", "template_id": "s3-block-public-access"}
	propose := func(base string) accepted {
		request["base_sha"] = base
		code, body := e.call(t, "POST", "/api/v1/findings/"+finding+"/proposals", "/api/v1/findings/{id}/proposals", request, nil)
		if code != 202 {
			t.Fatalf("propose: %d %s", code, truncate(body))
		}
		return decodeJSON[accepted](t, body)
	}
	view := func(id string) proposalView {
		code, body := e.call(t, "GET", "/api/v1/proposals/"+id, "/api/v1/proposals/{id}", nil, nil)
		if code != 200 {
			t.Fatalf("proposal %s: %d %s", id, code, truncate(body))
		}
		return decodeJSON[proposalView](t, body)
	}
	settled := func(id string) func() bool {
		return func() bool {
			r, err := e.st.GetProposal(ctx, p.WorkspaceID, id)
			return err == nil && r.State != "DRAFT"
		}
	}
	queued := func() int {
		d, err := e.st.QueueDepth(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return d["proposal"]
	}
	// rewrite stores a changed proposal the way the service does (version-checked), to stand in
	// for the passing of time or for a publication, which needs GitHub.
	rewrite := func(id string, change func(doc map[string]any) string) {
		rec, err := e.st.GetProposal(ctx, p.WorkspaceID, id)
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if err := json.Unmarshal(rec.Document, &doc); err != nil {
			t.Fatal(err)
		}
		rec.State = change(doc)
		doc["state"] = rec.State
		rec.Document, _ = json.Marshal(doc)
		if err := e.st.UpdateProposal(ctx, rec); err != nil {
			t.Fatal(err)
		}
	}

	// Success: a minimal patch of the clone's Terraform, then approval.
	ok := propose(sha).ID
	e.drain(t, settled(ok))
	v := view(ok)
	if v.State != expected {
		t.Fatalf("proposal state %s, want %s (%s %s %+v)", v.State, expected, v.Proposal.ErrorCode, v.Proposal.ErrorMessage, v.Proposal.Steps)
	}
	if v.Proposal.PatchHash == "" || !strings.Contains(v.Proposal.Diff, "+") || len(v.Proposal.Files) == 0 {
		t.Fatalf("expected a patch: %+v", v.Proposal)
	}
	for _, fc := range v.Proposal.Files {
		if !strings.HasSuffix(fc.Path, ".tf") || strings.Contains(fc.Path, "..") {
			t.Fatalf("patch touches %q", fc.Path)
		}
	}
	code, body := e.call(t, "POST", "/api/v1/proposals/"+ok+"/approve", "/api/v1/proposals/{id}/approve",
		map[string]any{"patch_hash": v.Proposal.PatchHash, "acknowledge_incomplete": v.State == "INCOMPLETE"}, nil)
	if code != 200 || view(ok).State != "APPROVED" {
		t.Fatalf("approve: %d %s", code, truncate(body))
	}

	// A repeated request keeps an approval in force: same proposal, unchanged, no new job.
	if a := propose(sha); a.ID != ok || a.State != "APPROVED" || queued() != 0 || view(ok).State != "APPROVED" {
		t.Fatalf("repeated request over an approval in force: %+v, %d queued", a, queued())
	}
	// An expired approval can no longer be published: a repeated request validates again.
	rewrite(ok, func(doc map[string]any) string {
		doc["approval_expires_at"] = time.Now().Add(-time.Minute).UTC().Format(time.RFC3339Nano)
		return "APPROVED"
	})
	if a := propose(sha); a.ID != ok || a.State != "DRAFT" || queued() != 1 {
		t.Fatalf("repeated request over an expired approval: %+v, %d queued", a, queued())
	}
	e.drain(t, settled(ok))
	if st := view(ok).State; st != expected {
		t.Fatalf("validated again: %s, want %s", st, expected)
	}
	// A published proposal keeps its pull request reference.
	const pr = "https://github.com/lab/golden-web/pull/1"
	rewrite(ok, func(doc map[string]any) string { doc["pr_ref"] = pr; return "PUBLISHED" })
	if a := propose(sha); a.ID != ok || a.State != "PUBLISHED" || queued() != 0 {
		t.Fatalf("repeated request over a publication: %+v, %d queued", a, queued())
	}
	if v := view(ok); v.State != "PUBLISHED" || v.Proposal.PRRef != pr {
		t.Fatalf("publication lost: %s %q", v.State, v.Proposal.PRRef)
	}
	// Approve and publish write over the version they read; anything newer wins.
	stale, err := e.st.GetProposal(ctx, p.WorkspaceID, ok)
	if err != nil {
		t.Fatal(err)
	}
	rewrite(ok, func(map[string]any) string { return "PUBLISHED" })
	if err := e.st.UpdateProposal(ctx, stale); !errors.Is(err, store.ErrProposalChanged) {
		t.Fatalf("stale update: want PROPOSAL_CHANGED, got %v", err)
	}

	// Second template, end to end: versioning of the same bucket.
	versioning := ""
	for _, it := range page.Items {
		if it.PolicyID == "S3-04" && it.TemplateID == "s3-versioning" {
			versioning = it.ID
		}
	}
	code, body = e.call(t, "POST", "/api/v1/findings/"+versioning+"/proposals", "/api/v1/findings/{id}/proposals",
		map[string]any{"repository": "lab/golden-web", "base_sha": sha, "template_id": "s3-versioning"}, nil)
	if code != 202 {
		t.Fatalf("propose versioning: %d %s", code, truncate(body))
	}
	v2 := decodeJSON[accepted](t, body).ID
	e.drain(t, settled(v2))
	if v := view(v2); v.State != expected || !strings.Contains(v.Proposal.Diff, `+    status = "Enabled"`) {
		t.Fatalf("versioning proposal: %s, want %s\n%s", v.State, expected, v.Proposal.Diff)
	}
	if realTF {
		for _, step := range view(v2).Proposal.Steps {
			if step.Status != "PASS" {
				t.Fatalf("with terraform every step must PASS: %+v", step)
			}
		}
	}

	// Failure: no worktree at an unknown commit; the proposal says so instead of staying DRAFT.
	zeros := strings.Repeat("0", 40)
	bad := propose(zeros).ID
	e.drain(t, settled(bad))
	if v := view(bad); v.State != "FAILED" || v.Proposal.ErrorCode != "WORKTREE_FAILED" {
		t.Fatalf("unknown commit: state %s code %q", v.State, v.Proposal.ErrorCode)
	}
	// Concurrent repeated requests for the failed proposal: validated again, by one job only.
	bodyJSON, _ := json.Marshal(map[string]any{"repository": "lab/golden-web", "template_id": "s3-block-public-access", "base_sha": zeros})
	codes := make([]int, 4)
	var wg sync.WaitGroup
	for i := range codes {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			req, _ := http.NewRequest("POST", e.srv.URL+"/api/v1/findings/"+finding+"/proposals", bytes.NewReader(bodyJSON))
			req.Header.Set("Authorization", "Bearer "+e.token)
			req.Header.Set("Content-Type", "application/json")
			if resp, err := http.DefaultClient.Do(req); err == nil {
				codes[i] = resp.StatusCode
				_ = resp.Body.Close()
			}
		}(i)
	}
	wg.Wait()
	if n := queued(); n != 1 || codes[0] != 202 || codes[1] != 202 || codes[2] != 202 || codes[3] != 202 {
		t.Fatalf("concurrent requests: statuses %v, %d proposal jobs queued (want 1)", codes, n)
	}
	e.drain(t, settled(bad))
	if v := view(bad); v.State != "FAILED" {
		t.Fatalf("retried proposal: %s", v.State)
	}

	// The worker removed its worktrees from the clone.
	out, err := exec.Command("git", "-C", clone, "worktree", "list", "--porcelain").Output()
	if err != nil || strings.Count(string(out), "worktree ") != 1 {
		t.Fatalf("worktrees left in the clone: %v\n%s", err, out)
	}
}
