// Package service is the single entry point used by the API and the MCP
// server. It validates requests, enforces workspace scope and roles, writes
// audit events, and talks to the store. Neither caller queries the store directly.
package service

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"

	awscol "cloud-security-scanner/internal/collect/aws"
	azcol "cloud-security-scanner/internal/collect/azure"
	k8scol "cloud-security-scanner/internal/collect/k8s"
	tf "cloud-security-scanner/internal/collect/terraform"
	"cloud-security-scanner/internal/config"
	"cloud-security-scanner/internal/domain"
	"cloud-security-scanner/internal/drift"
	"cloud-security-scanner/internal/github"
	"cloud-security-scanner/internal/policy"
	"cloud-security-scanner/internal/redact"
	"cloud-security-scanner/internal/remediate"
	"cloud-security-scanner/internal/store"
)

// Errors mapped by the API.
var (
	ErrForbidden  = redact.NewSafe("FORBIDDEN", "the caller's role does not allow this operation", false, nil)
	ErrValidation = func(msg string) error { return redact.NewSafe("VALIDATION_FAILED", msg, false, nil) }
)

// Service bundles dependencies.
type Service struct {
	Store    *store.PG
	Engine   *policy.Engine
	Baseline *config.Baseline
	Proc     *config.Process
	GitHub   *github.App // nil when not configured
	Now      func() time.Time
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func requireWrite(p store.Principal) error {
	if !p.CanWrite() {
		return ErrForbidden
	}
	return nil
}

func (s *Service) audit(ctx context.Context, p store.Principal, action, target string, details map[string]any) {
	_ = s.Store.Audit(ctx, p.WorkspaceID, p.Role+":"+p.Name, action, target, details, RequestID(ctx))
}

type ridKey struct{}

// WithRequestID stores the request id for audit events.
func WithRequestID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, ridKey{}, id)
}

// RequestID returns the request id or "".
func RequestID(ctx context.Context) string { s, _ := ctx.Value(ridKey{}).(string); return s }

// ---- sources ------------------------------------------------------------------

// TerraformScope is the allowed scope of a terraform source.
type TerraformScope struct {
	Repository string `json:"repository"`
	Workspace  string `json:"workspace"`
}

// CreateSourceRequest is POST /sources. It must not contain secrets.
type CreateSourceRequest struct {
	Name     string          `json:"name"`
	Provider string          `json:"provider"`
	Mode     string          `json:"mode"`
	Scope    json.RawMessage `json:"scope"`
}

// CreateSource validates and stores a source.
func (s *Service) CreateSource(ctx context.Context, p store.Principal, r CreateSourceRequest) (store.Source, error) {
	if err := requireWrite(p); err != nil {
		return store.Source{}, err
	}
	r.Name = strings.TrimSpace(r.Name)
	if r.Name == "" || len(r.Name) > 64 || strings.ContainsAny(r.Name, "\x00\n\r") {
		return store.Source{}, ErrValidation("name must be 1-64 printable characters")
	}
	if containsSecretField(r.Scope) {
		return store.Source{}, ErrValidation("scope must not contain credentials")
	}
	switch {
	case r.Provider == "aws" && (r.Mode == "LIVE" || r.Mode == "DEMO"):
		var sc awscol.Scope
		if err := strictJSON(r.Scope, &sc); err != nil {
			return store.Source{}, ErrValidation("aws scope must be {account_id, regions, services}")
		}
		if err := sc.Validate(); err != nil {
			return store.Source{}, err
		}
	case (r.Provider == "terraform" || r.Provider == "kubernetes") && r.Mode == "OFFLINE":
		var sc TerraformScope
		if err := strictJSON(r.Scope, &sc); err != nil || sc.Repository == "" || sc.Workspace == "" || len(sc.Repository) > 200 {
			return store.Source{}, ErrValidation(r.Provider + " OFFLINE scope must be {repository, workspace}")
		}
	case r.Provider == "kubernetes" && r.Mode == "LIVE":
		var sc k8scol.Scope
		if err := strictJSON(r.Scope, &sc); err != nil {
			return store.Source{}, ErrValidation("kubernetes LIVE scope must be {context, namespaces}")
		}
		if err := sc.Validate(); err != nil {
			return store.Source{}, err
		}
	case r.Provider == "azure" && (r.Mode == "LIVE" || r.Mode == "DEMO"):
		var sc azcol.Scope
		if err := strictJSON(r.Scope, &sc); err != nil {
			return store.Source{}, ErrValidation("azure scope must be {subscriptions, resource_groups}")
		}
		if err := sc.Validate(); err != nil {
			return store.Source{}, err
		}
	default:
		return store.Source{}, ErrValidation("supported combinations: aws+LIVE, aws+DEMO, terraform+OFFLINE, kubernetes+OFFLINE, kubernetes+LIVE, azure+DEMO, azure+LIVE")
	}
	src, err := s.Store.CreateSource(ctx, store.Source{WorkspaceID: p.WorkspaceID, Name: r.Name, Provider: r.Provider, Mode: r.Mode, AllowedScope: r.Scope})
	if err == nil {
		s.audit(ctx, p, "source.create", src.ID, map[string]any{"provider": r.Provider, "mode": r.Mode})
	}
	return src, err
}

func strictJSON(b []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

func containsSecretField(b []byte) bool {
	var m map[string]any
	if json.Unmarshal(b, &m) != nil {
		return false
	}
	for k := range m {
		if redact.SensitiveKey(k) {
			return true
		}
	}
	return redact.ContainsSecret(string(b))
}

// ---- imports ------------------------------------------------------------------

// ImportPlan decodes (bounded), sanitizes and stores a plan. The body is never logged or kept.
func (s *Service) ImportPlan(ctx context.Context, p store.Principal, body io.Reader, repository, tfWorkspace string) (store.Import, error) {
	if err := requireWrite(p); err != nil {
		return store.Import{}, err
	}
	if repository == "" || tfWorkspace == "" || len(repository) > 200 || len(tfWorkspace) > 100 {
		return store.Import{}, ErrValidation("repository and workspace query parameters are required")
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var buf bytes.Buffer
	h := hashingReader{r: body, buf: &buf}
	plan, err := tf.Decode(&h, tf.DefaultLimits)
	if err != nil {
		return store.Import{}, err
	}
	if ctx.Err() != nil {
		return store.Import{}, ctx.Err()
	}
	res := tf.Map(plan, repository+"/"+tfWorkspace, s.now())
	im, err := s.Store.CreateImport(ctx, store.Import{WorkspaceID: p.WorkspaceID, Repository: repository, TFWorkspace: tfWorkspace,
		PlanHash: domain.HashBytes(buf.Bytes()), FormatVersion: plan.FormatVersion, Summary: mustJSON(res.Summary), Records: res.Records, Coverage: res.Coverage})
	if err == nil {
		s.audit(ctx, p, "import.terraform", im.ID, map[string]any{"resources": len(res.Records), "format_version": plan.FormatVersion})
	}
	return im, err
}

// ManifestsFormat marks a Kubernetes manifest import in the imports table.
const ManifestsFormat = "kubernetes-manifests/1"

// ImportManifests decodes a bounded multi-document YAML stream of Kubernetes
// manifests and stores the sanitized records. Secrets and ConfigMaps in the
// stream are skipped before decoding; the body is never logged or kept.
func (s *Service) ImportManifests(ctx context.Context, p store.Principal, body io.Reader, repository, workspace string) (store.Import, error) {
	if err := requireWrite(p); err != nil {
		return store.Import{}, err
	}
	if repository == "" || workspace == "" || len(repository) > 200 || len(workspace) > 100 {
		return store.Import{}, ErrValidation("repository and workspace query parameters are required")
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	lim := k8scol.DefaultManifestLimits
	data, err := io.ReadAll(io.LimitReader(body, lim.MaxFileBytes*4+1))
	if err != nil {
		return store.Import{}, err
	}
	if int64(len(data)) > lim.MaxFileBytes*4 {
		return store.Import{}, k8scol.ErrTooLarge
	}
	m, err := k8scol.LoadManifests([]k8scol.File{{Name: "upload.yaml", Data: data}}, repository+"/"+workspace, s.now(), lim)
	if err != nil {
		return store.Import{}, err
	}
	if ctx.Err() != nil {
		return store.Import{}, ctx.Err()
	}
	summary := map[string]any{"records": len(m.Records), "files": m.Files}
	im, err := s.Store.CreateImport(ctx, store.Import{WorkspaceID: p.WorkspaceID, Repository: repository, TFWorkspace: workspace,
		PlanHash: m.Hash, FormatVersion: ManifestsFormat, Summary: mustJSON(summary), Records: m.Records, Coverage: m.Coverage})
	if err == nil {
		s.audit(ctx, p, "import.kubernetes", im.ID, map[string]any{"resources": len(m.Records)})
	}
	return im, err
}

type hashingReader struct {
	r   io.Reader
	buf *bytes.Buffer
}

func (h *hashingReader) Read(p []byte) (int, error) {
	n, err := h.r.Read(p)
	h.buf.Write(p[:n])
	return n, err
}

func mustJSON(v any) json.RawMessage { b, _ := json.Marshal(v); return b }

// ---- scans --------------------------------------------------------------------

// CreateScanRequest is POST /scans.
type CreateScanRequest struct {
	SourceID string          `json:"source_id"`
	Scope    json.RawMessage `json:"scope,omitempty"`
	ImportID string          `json:"import_id,omitempty"`
}

// CreateScan validates the scope against the source and enqueues the scan.
func (s *Service) CreateScan(ctx context.Context, p store.Principal, r CreateScanRequest, idemKey string) (store.Scan, bool, error) {
	if err := requireWrite(p); err != nil {
		return store.Scan{}, false, err
	}
	if idemKey == "" || len(idemKey) > 128 {
		return store.Scan{}, false, ErrValidation("Idempotency-Key header (1-128 chars) is required")
	}
	if !store.ValidID(r.SourceID) || (r.ImportID != "" && !store.ValidID(r.ImportID)) {
		return store.Scan{}, false, ErrValidation("source_id and import_id must be UUIDs")
	}
	src, err := s.Store.GetSource(ctx, p.WorkspaceID, r.SourceID)
	if err != nil {
		return store.Scan{}, false, err
	}
	scope := src.AllowedScope
	switch {
	case src.Mode == "OFFLINE":
		if r.ImportID == "" {
			return store.Scan{}, false, ErrValidation(src.Provider + " OFFLINE sources need import_id")
		}
		im, err := s.Store.GetImport(ctx, p.WorkspaceID, r.ImportID)
		if err != nil {
			return store.Scan{}, false, err
		}
		if (im.FormatVersion == ManifestsFormat) != (src.Provider == "kubernetes") {
			return store.Scan{}, false, ErrValidation("the import does not belong to a " + src.Provider + " source")
		}
	case src.Provider == "kubernetes":
		if r.ImportID != "" {
			return store.Scan{}, false, ErrValidation("kubernetes LIVE sources do not take import_id")
		}
		if len(r.Scope) > 0 {
			var allowed, req k8scol.Scope
			_ = json.Unmarshal(src.AllowedScope, &allowed)
			if err := strictJSON(r.Scope, &req); err != nil || req.Validate() != nil {
				return store.Scan{}, false, ErrValidation("scope must be {context, namespaces}")
			}
			if req.Context != allowed.Context || !subset(req.Namespaces, allowed.Namespaces) {
				return store.Scan{}, false, ErrValidation("requested scope exceeds the source's allowed scope")
			}
			scope = r.Scope
		}
	case src.Provider == "azure":
		if r.ImportID != "" {
			return store.Scan{}, false, ErrValidation("azure sources do not take import_id")
		}
		if len(r.Scope) > 0 {
			var allowed, req azcol.Scope
			_ = json.Unmarshal(src.AllowedScope, &allowed)
			if err := strictJSON(r.Scope, &req); err != nil || req.Validate() != nil {
				return store.Scan{}, false, ErrValidation("scope must be {subscriptions, resource_groups}")
			}
			rgsOK := len(allowed.ResourceGroups) == 0 || (len(req.ResourceGroups) > 0 && subset(req.ResourceGroups, allowed.ResourceGroups))
			if !subset(req.Subscriptions, allowed.Subscriptions) || !rgsOK {
				return store.Scan{}, false, ErrValidation("requested scope exceeds the source's allowed scope")
			}
			scope = r.Scope
		}
	case src.Provider == "aws":
		if r.ImportID != "" {
			return store.Scan{}, false, ErrValidation("aws sources do not take import_id")
		}
		if len(r.Scope) > 0 {
			var allowed, req awscol.Scope
			_ = json.Unmarshal(src.AllowedScope, &allowed)
			if err := strictJSON(r.Scope, &req); err != nil {
				return store.Scan{}, false, ErrValidation("scope must be {account_id, regions, services}")
			}
			if req.AccountID != allowed.AccountID || !subset(req.Regions, allowed.Regions) || !subset(req.Services, orAll(allowed.Services)) {
				return store.Scan{}, false, ErrValidation("requested scope exceeds the source's allowed scope")
			}
			scope = r.Scope
		}
	}
	reqHash := domain.HashBytes([]byte(r.SourceID + "|" + string(scope) + "|" + r.ImportID))
	sc, created, err := s.Store.CreateScan(ctx, store.Scan{WorkspaceID: p.WorkspaceID, SourceID: r.SourceID, ImportID: r.ImportID, Scope: scope,
		ScopeHash: domain.HashBytes(scope), RequestHash: reqHash, IdempotencyKey: idemKey})
	if err == nil && created {
		s.audit(ctx, p, "scan.create", sc.ID, map[string]any{"source_id": r.SourceID})
	}
	return sc, created, err
}

func orAll(s []string) []string {
	if len(s) == 0 {
		return awscol.Services
	}
	return s
}

func subset(a, b []string) bool {
	set := map[string]bool{}
	for _, x := range b {
		set[x] = true
	}
	for _, x := range a {
		if !set[x] {
			return false
		}
	}
	return true
}

// CancelScan requests cancellation (idempotent).
func (s *Service) CancelScan(ctx context.Context, p store.Principal, id string) (store.Scan, error) {
	if err := requireWrite(p); err != nil {
		return store.Scan{}, err
	}
	sc, err := s.Store.RequestCancel(ctx, p.WorkspaceID, id)
	if err == nil {
		s.audit(ctx, p, "scan.cancel", id, nil)
	}
	return sc, err
}

// ---- drift --------------------------------------------------------------------

// DriftRequest is POST /drift/comparisons.
type DriftRequest struct {
	BaselineID   string              `json:"baseline_id"`
	ObservedID   string              `json:"observed_id"`
	Confirmation *drift.Confirmation `json:"confirmation,omitempty"`
	Mappings     []drift.Mapping     `json:"mappings,omitempty"`
}

// CreateDrift validates ids (scan ids are resolved to their published snapshots) and enqueues.
func (s *Service) CreateDrift(ctx context.Context, p store.Principal, r DriftRequest) (string, error) {
	if err := requireWrite(p); err != nil {
		return "", err
	}
	if !store.ValidID(r.BaselineID) || !store.ValidID(r.ObservedID) || len(r.Mappings) > 1000 {
		return "", ErrValidation("baseline_id and observed_id must be scan ids; at most 1000 mappings")
	}
	b, err := s.Store.GetScan(ctx, p.WorkspaceID, r.BaselineID)
	if err != nil {
		return "", err
	}
	o, err := s.Store.GetScan(ctx, p.WorkspaceID, r.ObservedID)
	if err != nil {
		return "", err
	}
	if b.SnapshotID == "" || o.SnapshotID == "" {
		return "", redact.NewSafe("SNAPSHOT_NOT_PUBLISHED", "both scans must have a published snapshot", false, nil)
	}
	for i := range r.Mappings {
		r.Mappings[i].VerifiedBy = "operator"
	}
	id, err := s.Store.CreateDrift(ctx, p.WorkspaceID, b.SnapshotID, o.SnapshotID, r.Confirmation, r.Mappings)
	if err == nil {
		s.audit(ctx, p, "drift.create", id, map[string]any{"confirmed": r.Confirmation.Valid()})
	}
	return id, err
}

// ---- proposals ----------------------------------------------------------------

// ProposalRequest is POST /findings/{id}/proposals.
type ProposalRequest struct {
	Repository string `json:"repository"`
	BaseSHA    string `json:"base_sha"`
	TemplateID string `json:"template_id"`
	BaseBranch string `json:"base_branch"`
}

type proposalDoc struct {
	remediate.Proposal
	BaseBranch string `json:"base_branch"`
	Worktree   string `json:"-"`
}

// CreateProposal stores a DRAFT and enqueues validation (no publication).
func (s *Service) CreateProposal(ctx context.Context, p store.Principal, findingID string, r ProposalRequest) (store.ProposalRecord, error) {
	if err := requireWrite(p); err != nil {
		return store.ProposalRecord{}, err
	}
	if !store.ValidID(findingID) {
		return store.ProposalRecord{}, store.ErrNotFound
	}
	if !contains(s.Proc.AllowedRepos, r.Repository) {
		return store.ProposalRecord{}, remediate.ErrRepoNotAllowed
	}
	if _, ok := remediate.Templates[r.TemplateID]; !ok {
		return store.ProposalRecord{}, ErrValidation("unknown template_id")
	}
	if r.BaseBranch == "" {
		r.BaseBranch = "main"
	}
	f, err := s.Store.GetFinding(ctx, p.WorkspaceID, findingID)
	if err != nil {
		return store.ProposalRecord{}, err
	}
	if f.Finding.Lifecycle == domain.LifecycleResolved {
		return store.ProposalRecord{}, remediate.ErrNotFail
	}
	// Same request, same proposal: every input that changes the patch or its pull request is in the id.
	id := domain.HashBytes([]byte(p.WorkspaceID + "|" + f.Finding.Fingerprint + "|" + r.TemplateID + "|" + r.Repository + "|" + r.BaseSHA + "|" + r.BaseBranch))[:16]
	doc := proposalDoc{Proposal: remediate.Proposal{ID: id, FindingFingerprint: f.Finding.Fingerprint, PolicyID: f.Finding.PolicyID, ResourceKey: f.Finding.ResourceKey,
		TemplateID: r.TemplateID, Repository: r.Repository, BaseSHA: r.BaseSHA, State: remediate.StateDraft, CreatedAt: s.now()}, BaseBranch: r.BaseBranch}
	rec := store.ProposalRecord{ID: id, WorkspaceID: p.WorkspaceID, FindingID: findingID, Document: mustJSON(doc), State: string(remediate.StateDraft), BaseSHA: r.BaseSHA, Repository: r.Repository}
	stored, started, err := s.Store.StartProposal(ctx, rec)
	if err != nil {
		return rec, err
	}
	s.audit(ctx, p, "proposal.create", id, map[string]any{"template_id": r.TemplateID, "repository": r.Repository, "validation_started": started})
	return stored, nil
}

// LoadProposal decodes a stored proposal.
func (s *Service) LoadProposal(ctx context.Context, ws, id string) (*remediate.Proposal, string, error) {
	prop, branch, _, err := s.loadProposal(ctx, ws, id)
	return prop, branch, err
}

// loadProposal also returns the stored record, whose UpdatedAt is the version
// that updateProposal checks.
func (s *Service) loadProposal(ctx context.Context, ws, id string) (*remediate.Proposal, string, store.ProposalRecord, error) {
	rec, err := s.Store.GetProposal(ctx, ws, id)
	if err != nil {
		return nil, "", rec, err
	}
	var doc proposalDoc
	if err := json.Unmarshal(rec.Document, &doc); err != nil {
		return nil, "", rec, err
	}
	return &doc.Proposal, doc.BaseBranch, rec, nil
}

// updateProposal writes p over the version read in rec (store.ErrProposalChanged if it changed meanwhile).
func (s *Service) updateProposal(ctx context.Context, rec store.ProposalRecord, p *remediate.Proposal, branch string) error {
	rec.Document = mustJSON(proposalDoc{Proposal: *p, BaseBranch: branch})
	rec.State, rec.PatchHash, rec.BaseSHA = string(p.State), p.PatchHash, p.BaseSHA
	return s.Store.UpdateProposal(ctx, rec)
}

// ApproveRequest is POST /proposals/{id}/approve.
type ApproveRequest struct {
	PatchHash             string `json:"patch_hash"`
	AcknowledgeIncomplete bool   `json:"acknowledge_incomplete"`
}

// ApproveProposal binds approval to the patch hash and base SHA for one hour.
func (s *Service) ApproveProposal(ctx context.Context, p store.Principal, id string, r ApproveRequest) (*remediate.Proposal, error) {
	if err := requireWrite(p); err != nil {
		return nil, err
	}
	prop, branch, rec, err := s.loadProposal(ctx, p.WorkspaceID, id)
	if err != nil {
		return nil, err
	}
	if r.PatchHash != prop.PatchHash {
		return nil, remediate.ErrPatchChanged
	}
	if err := remediate.Approve(prop, p.Name, r.AcknowledgeIncomplete, s.now(), time.Hour); err != nil {
		return nil, err
	}
	if err := s.updateProposal(ctx, rec, prop, branch); err != nil {
		return nil, err
	}
	s.audit(ctx, p, "proposal.approve", id, map[string]any{"patch_hash": prop.PatchHash, "base_sha": prop.BaseSHA, "acknowledge_incomplete": r.AcknowledgeIncomplete})
	return prop, nil
}

// PublishRequest is POST /proposals/{id}/publish.
type PublishRequest struct {
	Confirm   bool   `json:"confirm"`
	PatchHash string `json:"patch_hash"`
	BaseSHA   string `json:"base_sha"`
}

// PublishProposal re-verifies base SHA, patch hash and expiry, then opens a draft PR.
func (s *Service) PublishProposal(ctx context.Context, p store.Principal, id string, r PublishRequest) (*remediate.Proposal, error) {
	if err := requireWrite(p); err != nil {
		return nil, err
	}
	if !r.Confirm {
		return nil, ErrValidation("explicit confirm=true is required")
	}
	prop, branch, rec, err := s.loadProposal(ctx, p.WorkspaceID, id)
	if err != nil {
		return nil, err
	}
	if r.PatchHash != prop.PatchHash || r.BaseSHA != prop.BaseSHA {
		return nil, remediate.ErrPatchChanged
	}
	if s.GitHub == nil {
		return nil, github.ErrNotConfigured
	}
	head, err := s.GitHub.HeadSHA(ctx, prop.Repository, branch)
	if err != nil {
		return nil, err
	}
	if err := remediate.CheckPublish(prop, head, s.now()); err != nil {
		if errors.Is(err, remediate.ErrBaseChanged) { // the approval was revoked: record it
			_ = s.updateProposal(ctx, rec, prop, branch)
		}
		s.audit(ctx, p, "proposal.publish_refused", id, map[string]any{"code": redact.ErrorCode(err)})
		return nil, err
	}
	files := make([]github.File, 0, len(prop.Files))
	for _, f := range prop.Files {
		files = append(files, github.File{Path: f.Path, Content: f.After})
	}
	pr, err := s.GitHub.PublishDraftPR(ctx, github.PublishRequest{Repository: prop.Repository, BaseBranch: branch, BaseSHA: prop.BaseSHA, ProposalID: prop.ID,
		Title: "cspm: " + prop.Title, Body: "Finding " + prop.PolicyID + " on `" + prop.ResourceKey + "`.\n\nValidation: " + validationSummary(prop) + "\n\n```diff\n" + redact.Truncate(prop.Diff, 50000) + "\n```", Files: files})
	if err != nil {
		return nil, err
	}
	prop.State = remediate.StatePublished
	prop.PRRef = pr.URL
	if err := s.updateProposal(ctx, rec, prop, branch); err != nil {
		return nil, err
	}
	s.audit(ctx, p, "proposal.publish", id, map[string]any{"pr": pr.URL, "reused": pr.Reused})
	return prop, nil
}

func validationSummary(p *remediate.Proposal) string {
	parts := make([]string, 0, len(p.Steps))
	for _, s := range p.Steps {
		parts = append(parts, s.Name+"="+s.Status)
	}
	return string(p.State) + " (" + strings.Join(parts, ", ") + ")"
}

// Worktree creates an isolated git worktree of an allowed repository at base SHA.
func (s *Service) Worktree(ctx context.Context, repo, sha string) (string, func(), error) {
	clone, ok := s.Proc.RepoWorktrees[repo]
	if !ok || !contains(s.Proc.AllowedRepos, repo) {
		return "", nil, remediate.ErrRepoNotAllowed
	}
	dir, err := os.MkdirTemp("", "cspm-wt-")
	if err != nil {
		return "", nil, err
	}
	_ = os.Remove(dir)
	cmd := gitOnClone(ctx, clone, "worktree", "add", "--detach", dir, sha)
	if out, err := cmd.CombinedOutput(); err != nil {
		return "", nil, redact.NewSafe("WORKTREE_FAILED", "could not create a worktree at the base commit: "+redact.Truncate(redact.String(string(out)), 200), false, err)
	}
	cleanup := func() {
		cctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		_ = gitOnClone(cctx, clone, "worktree", "remove", "--force", dir).Run()
		_ = os.RemoveAll(dir)
	}
	return dir, cleanup, nil
}

// gitOnClone runs git on an operator-configured clone (CSPM_REPOS) with a minimal
// environment. The clone is trusted by that configuration, so git's ownership check
// is lifted for that exact path only: inside the worker container a bind-mounted
// clone belongs to another uid. Hooks and fsmonitor are disabled on the command
// line, so no code from the repository runs in the worker. The host's git
// configuration is ignored (no system or global file, no autocrlf), so the worktree
// holds the committed bytes and the patch does not depend on where the worker runs.
func gitOnClone(ctx context.Context, clone string, args ...string) *exec.Cmd {
	full := append([]string{"-c", "safe.directory=" + clone, "-c", "core.hooksPath=" + os.DevNull, "-c", "core.fsmonitor=false",
		"-c", "core.autocrlf=false", "-C", clone}, args...)
	cmd := exec.CommandContext(ctx, "git", full...)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + os.TempDir(), "GIT_TERMINAL_PROMPT=0",
		"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + os.DevNull}
	return cmd
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// ErrNoSnapshot is returned by MCP tools when nothing is published yet.
var ErrNoSnapshot = errors.New("no published snapshot")

// String formats a principal for logs without secrets.
func String(p store.Principal) string { return fmt.Sprintf("%s:%s", p.Role, p.Name) }
