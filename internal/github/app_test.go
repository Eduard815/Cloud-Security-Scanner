package github

// Unit tests against an in-process HTTP server that emulates the GitHub REST
// endpoints the client uses. This is not an integration with github.com.

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

type fakeGitHub struct {
	mu       sync.Mutex
	head     string
	branches map[string]string // branch -> commit sha
	trees    map[string]string // commit -> tree
	prs      []map[string]any
	calls    []string
	forced   bool
}

func (f *fakeGitHub) handler(t *testing.T) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.calls = append(f.calls, r.Method+" "+r.URL.Path)
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
			w.WriteHeader(401)
			return
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		p := r.URL.Path
		switch {
		case r.Method == "POST" && strings.HasSuffix(p, "/access_tokens"):
			w.WriteHeader(201)
			fmt.Fprint(w, `{"token":"ghs_test","expires_at":"2099-01-01T00:00:00Z"}`)
		case r.Method == "GET" && p == "/repos/lab/repo/pulls":
			json.NewEncoder(w).Encode(f.prs)
		case r.Method == "GET" && strings.HasPrefix(p, "/repos/lab/repo/git/ref/heads/"):
			b := strings.TrimPrefix(p, "/repos/lab/repo/git/ref/heads/")
			sha := f.branches[b]
			if b == "main" {
				sha = f.head
			}
			if sha == "" {
				w.WriteHeader(404)
				return
			}
			fmt.Fprintf(w, `{"object":{"sha":%q}}`, sha)
		case r.Method == "GET" && strings.HasPrefix(p, "/repos/lab/repo/git/commits/"):
			c := strings.TrimPrefix(p, "/repos/lab/repo/git/commits/")
			tree := f.trees[c]
			if tree == "" {
				tree = "tree-of-" + c
			}
			fmt.Fprintf(w, `{"tree":{"sha":%q}}`, tree)
		case r.Method == "POST" && p == "/repos/lab/repo/git/blobs":
			w.WriteHeader(201)
			fmt.Fprint(w, `{"sha":"blob1"}`)
		case r.Method == "POST" && p == "/repos/lab/repo/git/trees":
			w.WriteHeader(201)
			fmt.Fprint(w, `{"sha":"newtree"}`)
		case r.Method == "POST" && p == "/repos/lab/repo/git/commits":
			w.WriteHeader(201)
			f.trees["newcommit"] = "newtree"
			fmt.Fprint(w, `{"sha":"newcommit"}`)
		case r.Method == "POST" && p == "/repos/lab/repo/git/refs":
			ref := strings.TrimPrefix(body["ref"].(string), "refs/heads/")
			if _, exists := f.branches[ref]; exists {
				w.WriteHeader(422)
				return
			}
			f.branches[ref] = body["sha"].(string)
			w.WriteHeader(201)
		case r.Method == "PATCH" && strings.Contains(p, "/git/refs/"):
			f.forced = true
			w.WriteHeader(200)
		case r.Method == "POST" && p == "/repos/lab/repo/pulls":
			if body["draft"] != true {
				t.Error("PR must be a draft")
			}
			pr := map[string]any{"number": len(f.prs) + 1, "html_url": "https://github.test/lab/repo/pull/1", "body": body["body"], "head": map[string]any{"sha": "newcommit"}}
			f.prs = append(f.prs, pr)
			w.WriteHeader(201)
			json.NewEncoder(w).Encode(pr)
		default:
			w.WriteHeader(404)
		}
	})
}

func testApp(t *testing.T, f *fakeGitHub) *App {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(f.handler(t))
	t.Cleanup(srv.Close)
	return newApp(Config{AppID: 1, InstallationID: 2, AllowedRepos: []string{"lab/repo"}}, key, srv.URL, srv.Client())
}

func req() PublishRequest {
	return PublishRequest{Repository: "lab/repo", BaseBranch: "main", BaseSHA: "base1", ProposalID: "p1", Title: "fix", Body: "diff", Files: []File{{Path: "main.tf", Content: "x"}}}
}

func TestPublishCreatesDraftAndRetryFindsIt(t *testing.T) {
	f := &fakeGitHub{head: "base1", branches: map[string]string{}, trees: map[string]string{}}
	a := testApp(t, f)
	pr, err := a.PublishDraftPR(context.Background(), req())
	if err != nil {
		t.Fatal(err)
	}
	if pr.Number != 1 || pr.Branch != "cspm/fix-p1" || pr.Reused {
		t.Fatalf("pr: %+v", pr)
	}
	again, err := a.PublishDraftPR(context.Background(), req())
	if err != nil || !again.Reused || again.Number != 1 {
		t.Fatalf("retry must find the existing PR: %+v %v", again, err)
	}
	if len(f.prs) != 1 {
		t.Fatalf("double publish created %d PRs", len(f.prs))
	}
	if f.forced {
		t.Fatal("force push attempted")
	}
}

func TestChangedBaseAndRefusedRepo(t *testing.T) {
	f := &fakeGitHub{head: "base2", branches: map[string]string{}, trees: map[string]string{}}
	a := testApp(t, f)
	if _, err := a.PublishDraftPR(context.Background(), req()); !errors.Is(err, ErrBaseChanged) {
		t.Fatalf("changed base: %v", err)
	}
	r := req()
	r.Repository = "evil/repo"
	if _, err := a.PublishDraftPR(context.Background(), r); !errors.Is(err, ErrRepoNotAllowed) {
		t.Fatalf("repo allow list: %v", err)
	}
	for _, c := range f.calls {
		if strings.Contains(c, "evil") {
			t.Fatal("refused repository must not be contacted")
		}
	}
}

func TestExistingBranchWithDifferentContentIsNotOverwritten(t *testing.T) {
	f := &fakeGitHub{head: "base1", branches: map[string]string{"cspm/fix-p1": "othercommit"}, trees: map[string]string{"othercommit": "othertree"}}
	a := testApp(t, f)
	if _, err := a.PublishDraftPR(context.Background(), req()); !errors.Is(err, ErrBranchConflict) {
		t.Fatalf("want branch conflict, got %v", err)
	}
	if f.forced {
		t.Fatal("force push attempted")
	}
}

func TestWorkflowPathsRefused(t *testing.T) {
	f := &fakeGitHub{head: "base1", branches: map[string]string{}, trees: map[string]string{}}
	a := testApp(t, f)
	r := req()
	r.Files = []File{{Path: ".github/workflows/x.yml", Content: "x"}}
	if _, err := a.PublishDraftPR(context.Background(), r); err == nil {
		t.Fatal("workflow files must not be committed")
	}
}

func TestJWTShape(t *testing.T) {
	f := &fakeGitHub{head: "base1", branches: map[string]string{}, trees: map[string]string{}}
	a := testApp(t, f)
	j, err := a.jwt()
	if err != nil || strings.Count(j, ".") != 2 {
		t.Fatalf("jwt: %v %q", err, j)
	}
}
