// Package github publishes approved proposals as draft pull requests through a
// GitHub App installed only on the dedicated repository. Permissions needed:
// Metadata read, Contents read/write, Pull requests write. The installation
// token is short-lived and kept in memory; the private key comes from a file
// supplied by the secret store. No merge, no force push, no protected branches.
package github

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"cloud-security-scanner/internal/redact"
)

// DefaultAPI is the only API host used in production.
const DefaultAPI = "https://api.github.com"

// Errors safe for API clients.
var (
	ErrRepoNotAllowed = redact.NewSafe("REPOSITORY_NOT_ALLOWED", "repository is not in the allow list", false, nil)
	ErrBaseChanged    = redact.NewSafe("BASE_CHANGED", "base branch head differs from the approved base commit", false, nil)
	ErrBranchConflict = redact.NewSafe("BRANCH_CONFLICT", "fix branch exists with different content; no force push", false, nil)
	ErrNotConfigured  = redact.NewSafe("GITHUB_NOT_CONFIGURED", "GitHub App is not configured; export the diff instead", false, nil)
)

// App is a GitHub App installation client.
type App struct {
	AppID          int64
	InstallationID int64
	key            *rsa.PrivateKey
	api            string
	http           *http.Client
	allowed        map[string]bool
	mu             sync.Mutex
	token          string
	tokenExp       time.Time
	now            func() time.Time
}

// Config for the app. The private key is read from a file path, never from the API.
type Config struct {
	AppID          int64
	InstallationID int64
	PrivateKeyFile string
	AllowedRepos   []string
}

// New creates the client against api.github.com.
func New(cfg Config) (*App, error) {
	if cfg.AppID == 0 || cfg.InstallationID == 0 || cfg.PrivateKeyFile == "" {
		return nil, ErrNotConfigured
	}
	pemBytes, err := os.ReadFile(cfg.PrivateKeyFile)
	if err != nil {
		return nil, redact.NewSafe("GITHUB_KEY_UNREADABLE", "GitHub App private key file is not readable", false, err)
	}
	key, err := ParseKey(pemBytes)
	if err != nil {
		return nil, err
	}
	return newApp(cfg, key, DefaultAPI, &http.Client{Timeout: 30 * time.Second}), nil
}

func newApp(cfg Config, key *rsa.PrivateKey, api string, hc *http.Client) *App {
	a := &App{AppID: cfg.AppID, InstallationID: cfg.InstallationID, key: key, api: strings.TrimRight(api, "/"), http: hc, allowed: map[string]bool{}, now: time.Now}
	for _, r := range cfg.AllowedRepos {
		a.allowed[r] = true
	}
	return a
}

// ParseKey reads an RSA private key (PKCS#1 or PKCS#8 PEM).
func ParseKey(b []byte) (*rsa.PrivateKey, error) {
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, redact.NewSafe("GITHUB_KEY_INVALID", "private key is not PEM", false, nil)
	}
	if k, err := x509.ParsePKCS1PrivateKey(blk.Bytes); err == nil {
		return k, nil
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, redact.NewSafe("GITHUB_KEY_INVALID", "private key is not RSA", false, err)
	}
	rk, ok := k.(*rsa.PrivateKey)
	if !ok {
		return nil, redact.NewSafe("GITHUB_KEY_INVALID", "private key is not RSA", false, nil)
	}
	return rk, nil
}

// jwt builds the RS256 app JWT (iat 60 s in the past, 9 minute lifetime).
func (a *App) jwt() (string, error) {
	now := a.now().UTC()
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
	claims, _ := json.Marshal(map[string]any{"iat": now.Add(-60 * time.Second).Unix(), "exp": now.Add(9 * time.Minute).Unix(), "iss": fmt.Sprint(a.AppID)})
	signing := header + "." + base64.RawURLEncoding.EncodeToString(claims)
	sum := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(rand.Reader, a.key, crypto.SHA256, sum[:])
	if err != nil {
		return "", err
	}
	return signing + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// installationToken returns a cached token or requests a new one.
func (a *App) installationToken(ctx context.Context) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.token != "" && a.now().Before(a.tokenExp.Add(-2*time.Minute)) {
		return a.token, nil
	}
	j, err := a.jwt()
	if err != nil {
		return "", err
	}
	var out struct {
		Token     string    `json:"token"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	if err := a.do(ctx, j, http.MethodPost, fmt.Sprintf("/app/installations/%d/access_tokens", a.InstallationID), nil, &out, http.StatusCreated); err != nil {
		return "", err
	}
	a.token, a.tokenExp = out.Token, out.ExpiresAt
	return a.token, nil
}

// apiError carries the HTTP status without the response body.
type apiError struct{ Status int }

func (e *apiError) Error() string     { return fmt.Sprintf("github api status %d", e.Status) }
func (e *apiError) ErrorCode() string { return fmt.Sprintf("GITHUB_HTTP_%d", e.Status) }

func (a *App) do(ctx context.Context, token, method, path string, body, out any, want ...int) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, a.api+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("User-Agent", "cloud-security-scanner")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := a.http.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	ok := false
	for _, w := range want {
		if resp.StatusCode == w {
			ok = true
		}
	}
	if !ok {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		return &apiError{Status: resp.StatusCode}
	}
	if out != nil {
		return json.NewDecoder(io.LimitReader(resp.Body, 10<<20)).Decode(out)
	}
	return nil
}

// File is one file to commit.
type File struct {
	Path    string
	Content string
}

// PublishRequest is an approved proposal.
type PublishRequest struct {
	Repository string // owner/name
	BaseBranch string
	BaseSHA    string
	ProposalID string
	Title      string
	Body       string
	Files      []File
}

// PR is the result.
type PR struct {
	Number  int    `json:"number"`
	URL     string `json:"html_url"`
	Branch  string `json:"branch"`
	Reused  bool   `json:"reused"`
	HeadSHA string `json:"head_sha"`
}

// Marker identifies the proposal in the PR body so retries find the existing PR.
func Marker(proposalID string) string { return "<!-- cspm-proposal:" + proposalID + " -->" }

// BranchName is cspm/fix-<proposal id>.
func BranchName(proposalID string) string { return "cspm/fix-" + proposalID }

// HeadSHA returns the current head of a branch.
func (a *App) HeadSHA(ctx context.Context, repo, branch string) (string, error) {
	if !a.allowed[repo] {
		return "", ErrRepoNotAllowed
	}
	tok, err := a.installationToken(ctx)
	if err != nil {
		return "", err
	}
	var ref struct {
		Object struct {
			SHA string `json:"sha"`
		} `json:"object"`
	}
	if err := a.do(ctx, tok, http.MethodGet, "/repos/"+repo+"/git/ref/heads/"+url.PathEscape(branch), nil, &ref, http.StatusOK); err != nil {
		return "", err
	}
	return ref.Object.SHA, nil
}

// PublishDraftPR creates (or finds) the draft PR for an approved proposal.
func (a *App) PublishDraftPR(ctx context.Context, r PublishRequest) (*PR, error) {
	if !a.allowed[r.Repository] {
		return nil, ErrRepoNotAllowed
	}
	owner, _, ok := strings.Cut(r.Repository, "/")
	if !ok || r.ProposalID == "" || len(r.Files) == 0 {
		return nil, redact.NewSafe("PUBLISH_INVALID", "repository, proposal and files are required", false, nil)
	}
	tok, err := a.installationToken(ctx)
	if err != nil {
		return nil, err
	}
	branch := BranchName(r.ProposalID)
	// 1. Retry safety: an open PR from the fix branch already exists.
	var prs []struct {
		Number int    `json:"number"`
		URL    string `json:"html_url"`
		Body   string `json:"body"`
		Head   struct {
			SHA string `json:"sha"`
		} `json:"head"`
	}
	q := url.Values{"head": {owner + ":" + branch}, "state": {"open"}}
	if err := a.do(ctx, tok, http.MethodGet, "/repos/"+r.Repository+"/pulls?"+q.Encode(), nil, &prs, http.StatusOK); err != nil {
		return nil, err
	}
	for _, p := range prs {
		if strings.Contains(p.Body, Marker(r.ProposalID)) {
			return &PR{Number: p.Number, URL: p.URL, Branch: branch, Reused: true, HeadSHA: p.Head.SHA}, nil
		}
	}
	// 2. Base must still be the approved commit.
	head, err := a.HeadSHA(ctx, r.Repository, r.BaseBranch)
	if err != nil {
		return nil, err
	}
	if head != r.BaseSHA {
		return nil, ErrBaseChanged
	}
	// 3. Build the commit on top of the base tree.
	var baseCommit struct {
		Tree struct {
			SHA string `json:"sha"`
		} `json:"tree"`
	}
	if err := a.do(ctx, tok, http.MethodGet, "/repos/"+r.Repository+"/git/commits/"+r.BaseSHA, nil, &baseCommit, http.StatusOK); err != nil {
		return nil, err
	}
	type treeEntry struct {
		Path string `json:"path"`
		Mode string `json:"mode"`
		Type string `json:"type"`
		SHA  string `json:"sha"`
	}
	var entries []treeEntry
	for _, f := range r.Files {
		if strings.HasPrefix(f.Path, "/") || strings.Contains(f.Path, "..") || strings.HasPrefix(f.Path, ".github/") {
			return nil, redact.NewSafe("PATH_NOT_ALLOWED", "file path not allowed in a fix commit", false, nil)
		}
		var blob struct {
			SHA string `json:"sha"`
		}
		if err := a.do(ctx, tok, http.MethodPost, "/repos/"+r.Repository+"/git/blobs", map[string]string{"content": f.Content, "encoding": "utf-8"}, &blob, http.StatusCreated); err != nil {
			return nil, err
		}
		entries = append(entries, treeEntry{Path: f.Path, Mode: "100644", Type: "blob", SHA: blob.SHA})
	}
	var tree struct {
		SHA string `json:"sha"`
	}
	if err := a.do(ctx, tok, http.MethodPost, "/repos/"+r.Repository+"/git/trees", map[string]any{"base_tree": baseCommit.Tree.SHA, "tree": entries}, &tree, http.StatusCreated); err != nil {
		return nil, err
	}
	var commit struct {
		SHA string `json:"sha"`
	}
	msg := r.Title + "\n\nProposed by cloud-security-scanner (proposal " + r.ProposalID + "). Review before merging; the scanner never merges."
	if err := a.do(ctx, tok, http.MethodPost, "/repos/"+r.Repository+"/git/commits", map[string]any{"message": msg, "tree": tree.SHA, "parents": []string{r.BaseSHA}}, &commit, http.StatusCreated); err != nil {
		return nil, err
	}
	// 4. Create the branch; an existing branch is reused only if it already points to an identical tree.
	err = a.do(ctx, tok, http.MethodPost, "/repos/"+r.Repository+"/git/refs", map[string]string{"ref": "refs/heads/" + branch, "sha": commit.SHA}, nil, http.StatusCreated)
	headSHA := commit.SHA
	var ae *apiError
	if errors.As(err, &ae) && ae.Status == http.StatusUnprocessableEntity {
		existing, herr := a.HeadSHA(ctx, r.Repository, branch)
		if herr != nil {
			return nil, herr
		}
		var ex struct {
			Tree struct {
				SHA string `json:"sha"`
			} `json:"tree"`
		}
		if err := a.do(ctx, tok, http.MethodGet, "/repos/"+r.Repository+"/git/commits/"+existing, nil, &ex, http.StatusOK); err != nil {
			return nil, err
		}
		if ex.Tree.SHA != tree.SHA {
			return nil, ErrBranchConflict
		}
		headSHA = existing
	} else if err != nil {
		return nil, err
	}
	// 5. Draft PR with the proposal marker.
	var pr struct {
		Number int    `json:"number"`
		URL    string `json:"html_url"`
	}
	body := r.Body + "\n\n" + Marker(r.ProposalID)
	if err := a.do(ctx, tok, http.MethodPost, "/repos/"+r.Repository+"/pulls", map[string]any{"title": r.Title, "head": branch, "base": r.BaseBranch, "body": body, "draft": true}, &pr, http.StatusCreated); err != nil {
		return nil, err
	}
	return &PR{Number: pr.Number, URL: pr.URL, Branch: branch, HeadSHA: headSHA}, nil
}
