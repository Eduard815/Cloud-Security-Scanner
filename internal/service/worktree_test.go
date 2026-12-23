// Unit test with the real git binary on a temporary repository (no database):
// the remediation worktree is checked out at the base commit, never runs code
// from the clone (hooks), is refused for repositories outside the allow list,
// and leaves nothing behind after cleanup.
package service

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"cloud-security-scanner/internal/config"
	"cloud-security-scanner/internal/remediate"
)

func TestWorktreeAtBaseCommitWithoutRunningRepositoryCode(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	clone := t.TempDir()
	git := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", clone}, args...)...)
		cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+os.DevNull,
			"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.invalid", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.invalid")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	write := func(path, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o755); err != nil { //nolint:gosec // the hook must be executable
			t.Fatal(err)
		}
	}
	git("init", "-q")
	write(filepath.Join(clone, "main.tf"), "# v1\n")
	git("add", "-A")
	git("commit", "-q", "-m", "v1")
	base := git("rev-parse", "HEAD")
	write(filepath.Join(clone, "main.tf"), "# v2\n")
	git("commit", "-q", "-am", "v2")

	// A post-checkout hook in the clone. Control: plain git runs it on worktree add.
	marker := filepath.Join(t.TempDir(), "hook-ran")
	write(filepath.Join(clone, ".git", "hooks", "post-checkout"), "#!/bin/sh\necho ran > '"+filepath.ToSlash(marker)+"'\n")
	control := filepath.Join(t.TempDir(), "control")
	git("worktree", "add", "--detach", control, base)
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("control: the hook did not run with plain git, so its suppression cannot be tested: %v", err)
	}
	git("worktree", "remove", "--force", control)
	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}

	s := &Service{Proc: &config.Process{AllowedRepos: []string{"lab/x"}, RepoWorktrees: map[string]string{"lab/x": clone}}}
	dir, cleanup, err := s.Worktree(context.Background(), "lab/x", base)
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(dir, "main.tf"))
	if err != nil || string(got) != "# v1\n" {
		t.Fatalf("worktree is not at the base commit: %q %v", got, err)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("a hook of the clone ran in the worker")
	}
	cleanup()
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("worktree directory left behind: %v", err)
	}
	if n := strings.Count(git("worktree", "list", "--porcelain"), "worktree "); n != 1 {
		t.Fatalf("worktree still registered in the clone (%d entries)", n)
	}

	// Outside the allow list, or allowed without a configured clone: refused before git runs.
	for _, repo := range []string{"other/repo", "lab/y"} {
		s.Proc.AllowedRepos = append(s.Proc.AllowedRepos, "lab/y")
		if _, _, err := s.Worktree(context.Background(), repo, base); !errors.Is(err, remediate.ErrRepoNotAllowed) {
			t.Fatalf("%s: want REPOSITORY_NOT_ALLOWED, got %v", repo, err)
		}
	}
	// A commit the clone does not have is a safe WORKTREE_FAILED error.
	if _, _, err := s.Worktree(context.Background(), "lab/x", strings.Repeat("0", 40)); err == nil || !strings.Contains(err.Error(), "WORKTREE_FAILED") {
		t.Fatalf("unknown commit: want WORKTREE_FAILED, got %v", err)
	}
}
