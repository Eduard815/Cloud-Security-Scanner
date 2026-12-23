package remediate

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cloud-security-scanner/internal/domain"
)

const sha = "0123456789abcdef0123456789abcdef01234567"

var lab = filepath.Join("..", "..", "lab")

// copyDir makes an isolated worktree copy so tests never touch the lab files.
func copyDir(t *testing.T, src string) string {
	t.Helper()
	dst := t.TempDir()
	if err := copyPatched(src, dst, nil); err != nil {
		t.Fatal(err)
	}
	return dst
}

func finding(policy, addr string) domain.Finding {
	return domain.Finding{Fingerprint: "fp-" + policy, PolicyID: policy, ResourceKey: domain.TerraformKey("lab/golden-web", addr), Lifecycle: domain.LifecycleNew}
}

func req(dir, policy, tpl, addr string) Request {
	return Request{Finding: finding(policy, addr), TerraformAddr: addr, TemplateID: tpl, Repository: "lab-org/cspm-lab",
		BaseSHA: sha, WorktreeDir: dir, AllowedRepos: []string{"lab-org/cspm-lab"}, Now: time.Unix(0, 0)}
}

func TestBPAOnExistingBlockIsMinimalAndDeterministic(t *testing.T) {
	dir := copyDir(t, filepath.Join(lab, "terraform", "offline-only", "golden-web"))
	p1, err := Propose(context.Background(), req(dir, "S3-01", "s3-block-public-access", "aws_s3_bucket.customer_data"))
	if err != nil {
		t.Fatal(err)
	}
	p2, _ := Propose(context.Background(), req(dir, "S3-01", "s3-block-public-access", "aws_s3_bucket.customer_data"))
	if p1.PatchHash == "" || p1.PatchHash != p2.PatchHash || p1.Diff != p2.Diff {
		t.Fatal("patch must be deterministic")
	}
	if len(p1.Files) != 1 || p1.Files[0].Path != "main.tf" {
		t.Fatalf("only main.tf should change: %+v", p1.Files)
	}
	added, removed := 0, 0
	for _, l := range strings.Split(p1.Diff, "\n") {
		if strings.HasPrefix(l, "+") && !strings.HasPrefix(l, "+++") {
			added++
			if !strings.Contains(l, "= true") {
				t.Errorf("unexpected added line %q", l)
			}
		}
		if strings.HasPrefix(l, "-") && !strings.HasPrefix(l, "---") {
			removed++
		}
	}
	if added != 2 || removed != 2 {
		t.Fatalf("diff must flip exactly two flags, got +%d -%d:\n%s", added, removed, p1.Diff)
	}
	// Source files in the worktree are not modified by Propose.
	b, _ := os.ReadFile(filepath.Join(dir, "main.tf"))
	if !strings.Contains(string(b), "block_public_policy     = false") {
		t.Fatal("Propose must not write to the worktree")
	}
}

func TestNewBlocksAppendedWhenMissing(t *testing.T) {
	dir := copyDir(t, filepath.Join(lab, "fixtures", "remediation", "no-bpa-block"))
	p, err := Propose(context.Background(), req(dir, "S3-01", "s3-block-public-access", "aws_s3_bucket.reports"))
	if err != nil {
		t.Fatal(err)
	}
	after := p.Files[0].After
	if !strings.Contains(after, `resource "aws_s3_bucket_public_access_block" "reports"`) || !strings.Contains(after, "bucket = aws_s3_bucket.reports.id") {
		t.Fatalf("expected appended BPA block:\n%s", after)
	}
	dir2 := copyDir(t, filepath.Join(lab, "fixtures", "remediation", "inline-versioning"))
	p2, err := Propose(context.Background(), req(dir2, "S3-04", "s3-versioning", "aws_s3_bucket.archive"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(p2.Files[0].After, "enabled = true") {
		t.Fatalf("inline versioning must be enabled:\n%s", p2.Files[0].After)
	}
}

func TestNonConstantValueGivesManualRecommendation(t *testing.T) {
	dir := copyDir(t, filepath.Join(lab, "fixtures", "remediation", "non-constant"))
	p, err := Propose(context.Background(), req(dir, "S3-01", "s3-block-public-access", "aws_s3_bucket.data"))
	if err != nil {
		t.Fatal(err)
	}
	if !p.ManualOnly || p.Diff != "" || p.Recommendation == "" {
		t.Fatalf("expected manual-only proposal, got %+v", p)
	}
}

func TestGuards(t *testing.T) {
	dir := copyDir(t, filepath.Join(lab, "terraform", "offline-only", "golden-web"))
	r := req(dir, "S3-01", "s3-versioning", "aws_s3_bucket.customer_data")
	if _, err := Propose(context.Background(), r); !errors.Is(err, ErrTemplateMismatch) {
		t.Errorf("template mismatch: %v", err)
	}
	r = req(dir, "S3-01", "s3-block-public-access", "aws_s3_bucket.customer_data")
	r.Repository = "someone-else/repo"
	if _, err := Propose(context.Background(), r); !errors.Is(err, ErrRepoNotAllowed) {
		t.Errorf("repository allow list: %v", err)
	}
	r = req(dir, "S3-01", "s3-block-public-access", "aws_s3_bucket.customer_data")
	r.BaseSHA = "main"
	if _, err := Propose(context.Background(), r); !errors.Is(err, ErrBadBaseSHA) {
		t.Errorf("base sha: %v", err)
	}
	r = req(dir, "S3-01", "s3-block-public-access", "module.evil.aws_s3_bucket.x")
	if _, err := Propose(context.Background(), r); err == nil {
		t.Error("unknown module must be refused")
	}
	r = req(dir, "S3-01", "s3-block-public-access", "aws_s3_bucket.customer_data")
	r.DeclaredPublic = true
	if p, _ := Propose(context.Background(), r); p == nil || !p.ManualOnly {
		t.Error("declared-public bucket must get a manual recommendation only")
	}
	r = req(dir, "S3-01", "s3-block-public-access", "aws_s3_bucket.customer_data")
	r.Finding.Lifecycle = domain.LifecycleResolved
	if _, err := Propose(context.Background(), r); !errors.Is(err, ErrNotFail) {
		t.Errorf("resolved finding: %v", err)
	}
}

func TestPathTraversalModuleRefused(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "main.tf"), []byte("module \"x\" {\n  source = \"../../etc\"\n}\n"), 0o600)
	if _, _, err := locate(dir, "module.x.aws_s3_bucket.b"); err == nil {
		t.Fatal("module source outside the worktree must be refused")
	}
}

func TestValidationAndApprovalLifecycle(t *testing.T) {
	dir := copyDir(t, filepath.Join(lab, "terraform", "offline-only", "golden-web"))
	p, err := Propose(context.Background(), req(dir, "S3-01", "s3-block-public-access", "aws_s3_bucket.customer_data"))
	if err != nil {
		t.Fatal(err)
	}
	Validate(context.Background(), p, dir, ValidateOptions{TerraformBin: "definitely-not-terraform-xyz",
		Reevaluate: func(context.Context) (bool, []string, error) { return true, nil, nil }})
	steps := map[string]string{}
	for _, s := range p.Steps {
		steps[s.Name] = s.Status
	}
	for _, n := range []string{"allowed_files_only", "no_secrets", "hcl_syntax", "hcl_format", "idempotent", "reevaluation"} {
		if steps[n] != "PASS" {
			t.Errorf("step %s = %s", n, steps[n])
		}
	}
	// No terraform in the runner: fmt/validate are SKIPPED, so the proposal is INCOMPLETE, never VALIDATED.
	if p.State != StateIncomplete || steps["terraform_validate"] != "SKIPPED" {
		t.Fatalf("want INCOMPLETE with skipped terraform steps, got %s %v", p.State, steps)
	}
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	if err := Approve(p, "op", false, now, time.Hour); !errors.Is(err, ErrCannotApprove) {
		t.Fatal("INCOMPLETE must not be approved without acknowledgement")
	}
	if err := Approve(p, "op", true, now, time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := CheckPublish(p, sha, now.Add(2*time.Hour)); !errors.Is(err, ErrApprovalExpired) {
		t.Errorf("expired approval: %v", err)
	}
	if err := CheckPublish(p, sha, now.Add(time.Minute)); err != nil {
		t.Errorf("valid publish check: %v", err)
	}
	if err := CheckPublish(p, strings.Repeat("f", 40), now.Add(time.Minute)); !errors.Is(err, ErrBaseChanged) || p.State != StateDraft {
		t.Errorf("changed base must invalidate the approval: %v state=%s", err, p.State)
	}
	p.State = StatePublished
	if err := CheckPublish(p, sha, now); !errors.Is(err, ErrAlreadyPublished) {
		t.Errorf("double publish: %v", err)
	}
}

func TestReevaluationFailureRejects(t *testing.T) {
	dir := copyDir(t, filepath.Join(lab, "terraform", "offline-only", "golden-web"))
	p, _ := Propose(context.Background(), req(dir, "S3-01", "s3-block-public-access", "aws_s3_bucket.customer_data"))
	Validate(context.Background(), p, dir, ValidateOptions{TerraformBin: "definitely-not-terraform-xyz",
		Reevaluate: func(context.Context) (bool, []string, error) { return true, []string{"EC2-04 sg"}, nil }})
	if p.State != StateRejected {
		t.Fatalf("regression must reject, got %s", p.State)
	}
}

func TestCopyNeverFollowsSymlinks(t *testing.T) {
	src, dst, outside := t.TempDir(), t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "secret.tf"), []byte("leak"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "main.tf"), []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "secret.tf"), filepath.Join(src, "link.tf")); err != nil {
		t.Skipf("symlinks not available here: %v", err)
	}
	if err := copyPatched(src, dst, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dst, "link.tf")); err == nil {
		t.Fatal("a symlink must not be copied or followed")
	}
	if b, _ := os.ReadFile(filepath.Join(dst, "main.tf")); string(b) != "ok" {
		t.Fatal("regular file must be copied")
	}
}
