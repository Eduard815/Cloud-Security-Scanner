package service

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"sort"
	"strings"
	"time"

	"cloud-security-scanner/internal/domain"
	"cloud-security-scanner/internal/graph"
	"cloud-security-scanner/internal/paths"
	"cloud-security-scanner/internal/redact"
	"cloud-security-scanner/internal/store"
)

// SnapshotRef tells callers which snapshot answered and whether it is partial.
type SnapshotRef struct {
	SnapshotID  string    `json:"snapshot_id"`
	ScanID      string    `json:"scan_id"`
	Partial     bool      `json:"partial"`
	PublishedAt time.Time `json:"published_at"`
	Note        string    `json:"note,omitempty"`
}

// latestOf returns the last complete snapshot matching f, or the last published one flagged PARTIAL.
func (s *Service) latestOf(ctx context.Context, ws string, f store.SnapshotFilter) (SnapshotRef, error) {
	snaps, err := s.Store.LatestSnapshotsOf(ctx, ws, f, true, 1)
	if err != nil {
		return SnapshotRef{}, err
	}
	if len(snaps) == 1 {
		return SnapshotRef{SnapshotID: snaps[0].ID, ScanID: snaps[0].ScanID, PublishedAt: snaps[0].PublishedAt}, nil
	}
	snaps, err = s.Store.LatestSnapshotsOf(ctx, ws, f, false, 1)
	if err != nil {
		return SnapshotRef{}, err
	}
	if len(snaps) == 0 {
		return SnapshotRef{}, ErrNoSnapshot
	}
	return SnapshotRef{SnapshotID: snaps[0].ID, ScanID: snaps[0].ScanID, Partial: true, PublishedAt: snaps[0].PublishedAt,
		Note: "no complete snapshot exists; this answer comes from a PARTIAL snapshot and unobserved areas are unknown"}, nil
}

// sourceFilter returns the filter of the source that owns key (the source of the
// most recent snapshot holding it); an unknown key falls back to the whole workspace.
func (s *Service) sourceFilter(ctx context.Context, ws, key string) (store.SnapshotFilter, error) {
	src, err := s.Store.SourceOfResource(ctx, ws, key)
	if errors.Is(err, store.ErrNotFound) {
		return store.SnapshotFilter{}, nil
	}
	return store.SnapshotFilter{SourceID: src}, err
}

// latestFor answers a question about one resource from the snapshots of its own source.
func (s *Service) latestFor(ctx context.Context, ws, key string) (SnapshotRef, error) {
	f, err := s.sourceFilter(ctx, ws, key)
	if err != nil {
		return SnapshotRef{}, err
	}
	return s.latestOf(ctx, ws, f)
}

// FindingSummary is a redacted finding for agents.
type FindingSummary struct {
	PolicyID   string            `json:"policy_id"`
	Title      string            `json:"title"`
	Severity   domain.Severity   `json:"severity"`
	Priority   domain.ScoreRange `json:"priority"`
	Confidence domain.Confidence `json:"confidence"`
	Lifecycle  domain.Lifecycle  `json:"lifecycle"`
	ReasonCode string            `json:"reason_code"`
	Evidence   map[string]any    `json:"evidence"`
}

// FindingsResult is list_findings.
type FindingsResult struct {
	Snapshot    SnapshotRef      `json:"snapshot"`
	ResourceKey string           `json:"resource_key"`
	Findings    []FindingSummary `json:"findings"`
	Truncated   bool             `json:"truncated"`
}

const maxItems = 25

// ListFindingsFor returns active findings of a resource in the latest snapshot.
func (s *Service) ListFindingsFor(ctx context.Context, p store.Principal, key string) (FindingsResult, error) {
	ref, err := s.latestFor(ctx, p.WorkspaceID, key)
	if err != nil {
		return FindingsResult{}, err
	}
	fs, err := s.Store.FindingsForResource(ctx, ref.SnapshotID, key, maxItems+1)
	if err != nil {
		return FindingsResult{}, err
	}
	out := FindingsResult{Snapshot: ref, ResourceKey: key, Findings: []FindingSummary{}}
	if len(fs) > maxItems {
		fs, out.Truncated = fs[:maxItems], true
	}
	for _, f := range fs {
		out.Findings = append(out.Findings, FindingSummary{PolicyID: f.PolicyID, Title: f.Title, Severity: f.Severity, Priority: f.Priority,
			Confidence: f.Confidence, Lifecycle: f.Lifecycle, ReasonCode: f.ReasonCode, Evidence: map[string]any{
				"field_paths": f.Evidence.FieldPaths, "expected": redact.Truncate(f.Evidence.Expected, 300), "observed_at": f.Evidence.ObservedAt,
				"source": f.Evidence.Source, "confidence": f.Evidence.Confidence, "values": redact.Value(f.Evidence.Values)}})
	}
	return out, nil
}

// PathsResult is get_potential_paths.
type PathsResult struct {
	Snapshot   SnapshotRef       `json:"snapshot"`
	GraphState domain.GraphState `json:"graph_state"`
	Paths      []paths.Path      `json:"paths"`
	Truncated  bool              `json:"truncated"`
	Disclaimer string            `json:"disclaimer"`
}

// PotentialPaths returns paths crossing the resource (steps and relation states included).
func (s *Service) PotentialPaths(ctx context.Context, p store.Principal, key string) (PathsResult, error) {
	ref, err := s.latestFor(ctx, p.WorkspaceID, key)
	if err != nil {
		return PathsResult{}, err
	}
	v, err := s.Store.PathsThrough(ctx, ref.SnapshotID, key)
	if err != nil {
		return PathsResult{}, err
	}
	out := PathsResult{Snapshot: ref, GraphState: v.State, Paths: v.Paths, Truncated: v.Truncated, Disclaimer: paths.Disclaimer}
	if len(out.Paths) > maxItems {
		out.Paths, out.Truncated = out.Paths[:maxItems], true
	}
	return out, nil
}

// ExposureResult is get_resource_exposure.
type ExposureResult struct {
	Snapshot    SnapshotRef       `json:"snapshot"`
	ResourceKey string            `json:"resource_key"`
	Exposed     string            `json:"exposed"` // yes | no_evidence | unknown
	Relations   []domain.Relation `json:"evidence"`
	FieldStates map[string]string `json:"exposure_field_states"`
	Note        string            `json:"note"`
}

var exposureFields = []string{"network.public_ip", "links.security_groups", "policy_status.is_public", "publicly_accessible",
	"public_access_block.restrict_public_buckets", "public_access_block.block_public_policy"}

// ResourceExposure reports EXPOSED_TO evidence for one resource.
func (s *Service) ResourceExposure(ctx context.Context, p store.Principal, key string) (ExposureResult, error) {
	ref, err := s.latestFor(ctx, p.WorkspaceID, key)
	if err != nil {
		return ExposureResult{}, err
	}
	res, err := s.Store.ResourceIn(ctx, ref.SnapshotID, key)
	if err != nil {
		return ExposureResult{}, err
	}
	rels, err := s.Store.RelationsInto(ctx, ref.SnapshotID, key, graph.RelExposedTo)
	if err != nil {
		return ExposureResult{}, err
	}
	var states map[string]string
	_ = json.Unmarshal(res.FieldStates, &states)
	fs := map[string]string{}
	for _, f := range exposureFields {
		if st, ok := states[f]; ok {
			fs[f] = st
		}
	}
	out := ExposureResult{Snapshot: ref, ResourceKey: key, Relations: rels, FieldStates: fs, Exposed: "no_evidence",
		Note: "Exposure is derived from configuration: AWS public address and open ingress or public policy status; Azure public IP and NSG; Kubernetes NodePort/LoadBalancer/external-IP Service selecting the workload (INFERRED). It is not proof of reachability."}
	for _, r := range rels {
		if r.State == domain.RelObserved {
			out.Exposed = "yes"
		} else if out.Exposed != "yes" {
			out.Exposed = "unknown"
		}
	}
	if out.Exposed == "no_evidence" {
		for _, st := range fs {
			if st != string(domain.FieldKnown) {
				out.Exposed = "unknown"
			}
		}
	}
	return out, nil
}

// ChangesResult is get_config_changes.
type ChangesResult struct {
	ResourceKey string        `json:"resource_key"`
	From        *SnapshotRef  `json:"from_snapshot"`
	To          *SnapshotRef  `json:"to_snapshot"`
	Status      string        `json:"status"` // unchanged | changed | added | removed | insufficient_history
	Changes     []FieldChange `json:"changes"`
}

// FieldChange is one attribute difference.
type FieldChange struct {
	Field    string `json:"field"`
	Before   any    `json:"before,omitempty"`
	After    any    `json:"after,omitempty"`
	StateOld string `json:"state_before"`
	StateNew string `json:"state_after"`
}

// ConfigChanges compares the resource between the last two complete snapshots.
func (s *Service) ConfigChanges(ctx context.Context, p store.Principal, key string) (ChangesResult, error) {
	out := ChangesResult{ResourceKey: key, Changes: []FieldChange{}}
	f, err := s.sourceFilter(ctx, p.WorkspaceID, key)
	if err != nil {
		return out, err
	}
	snaps, err := s.Store.LatestSnapshotsOf(ctx, p.WorkspaceID, f, true, 2)
	if err != nil {
		return out, err
	}
	if len(snaps) < 2 {
		out.Status = "insufficient_history"
		return out, nil
	}
	to := SnapshotRef{SnapshotID: snaps[0].ID, ScanID: snaps[0].ScanID, PublishedAt: snaps[0].PublishedAt}
	from := SnapshotRef{SnapshotID: snaps[1].ID, ScanID: snaps[1].ScanID, PublishedAt: snaps[1].PublishedAt}
	out.From, out.To = &from, &to
	a, errA := s.Store.ResourceIn(ctx, from.SnapshotID, key)
	b, errB := s.Store.ResourceIn(ctx, to.SnapshotID, key)
	switch {
	case errA != nil && errB != nil:
		return out, store.ErrNotFound
	case errA != nil:
		out.Status = "added"
		return out, nil
	case errB != nil:
		out.Status = "removed"
		return out, nil
	}
	if a.Hash == b.Hash {
		out.Status = "unchanged"
		return out, nil
	}
	var av, bv map[string]any
	var as, bs map[string]string
	_ = json.Unmarshal(a.Attributes, &av)
	_ = json.Unmarshal(b.Attributes, &bv)
	_ = json.Unmarshal(a.FieldStates, &as)
	_ = json.Unmarshal(b.FieldStates, &bs)
	fields := map[string]bool{}
	for k := range as {
		fields[k] = true
	}
	for k := range bs {
		fields[k] = true
	}
	keys := make([]string, 0, len(fields))
	for k := range fields {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, f := range keys {
		x, _ := getPath(av, f)
		y, _ := getPath(bv, f)
		if as[f] != bs[f] || !reflect.DeepEqual(x, y) {
			out.Changes = append(out.Changes, FieldChange{Field: f, Before: redact.Value(x), After: redact.Value(y), StateOld: as[f], StateNew: bs[f]})
		}
		if len(out.Changes) >= maxItems {
			break
		}
	}
	out.Status = "changed"
	return out, nil
}

func getPath(m map[string]any, path string) (any, bool) {
	var cur any = m
	for _, p := range strings.Split(path, ".") {
		mm, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		cur, ok = mm[p]
		if !ok {
			return nil, false
		}
	}
	return cur, true
}

// CoverageResult is get_coverage.
type CoverageResult struct {
	Snapshot SnapshotRef     `json:"snapshot"`
	Scope    string          `json:"scope"`
	Complete bool            `json:"complete"`
	Entries  domain.Coverage `json:"entries"`
	Note     string          `json:"note"`
}

// Coverage returns what could and could not be read, filtered by collector prefix.
func (s *Service) Coverage(ctx context.Context, p store.Principal, scope string) (CoverageResult, error) {
	f := store.SnapshotFilter{}
	for prefix, provider := range map[string]string{"aws.": "aws", "k8s.": "kubernetes", "azure.": "azure", "terraform:": "terraform", "manifests:": "kubernetes"} {
		if strings.HasPrefix(scope, prefix) {
			f.Provider = provider
		}
	}
	ref, err := s.latestOf(ctx, p.WorkspaceID, f)
	if err != nil {
		return CoverageResult{}, err
	}
	cov, err := s.Store.CoverageOfSnapshot(ctx, ref.SnapshotID)
	if err != nil {
		return CoverageResult{}, err
	}
	out := CoverageResult{Snapshot: ref, Scope: scope, Entries: domain.Coverage{}, Note: "PARTIAL, DENIED and ERROR areas are unknown, not safe."}
	for _, e := range cov {
		if scope == "" || strings.HasPrefix(e.Collector, scope) {
			out.Entries = append(out.Entries, e)
		}
	}
	out.Complete = out.Entries.Complete()
	return out, nil
}
