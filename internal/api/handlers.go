package api

import (
	"encoding/csv"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"cloud-security-scanner/internal/auth"
	"cloud-security-scanner/internal/domain"
	"cloud-security-scanner/internal/paths"
	"cloud-security-scanner/internal/redact"
	"cloud-security-scanner/internal/service"
	"cloud-security-scanner/internal/store"
)

func (s *Server) readyz(w http.ResponseWriter, r *http.Request) {
	if s.Ready != nil {
		if err := s.Ready(r.Context()); err != nil {
			writeError(w, r, 503, "NOT_READY", "database not reachable", true)
			return
		}
	}
	writeJSON(w, 200, map[string]string{"status": "ready"})
}

// ---- session --------------------------------------------------------------------

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Token string `json:"token"`
	}
	if err := decode(w, r, &body); err != nil {
		s.fail(w, r, err)
		return
	}
	if body.Token == "" || len(body.Token) > 256 {
		writeError(w, r, 401, "UNAUTHENTICATED", "invalid token", false)
		return
	}
	hash := auth.Hash(body.Token)
	p, err := s.Tokens.LookupToken(r.Context(), hash, s.now())
	if err != nil || p.Role == "mcp" {
		writeError(w, r, 401, "UNAUTHENTICATED", "invalid token", false)
		return
	}
	csrf := s.Sessions.Issue(w, hash, s.now())
	s.auditLog(r, p, "session.login", p.TokenID, nil)
	writeJSON(w, 200, map[string]string{"role": p.Role, "csrf_token": csrf})
}

func (s *Server) auditLog(r *http.Request, p store.Principal, action, target string, details map[string]any) {
	if s.Svc == nil || s.Svc.Store == nil {
		return
	}
	_ = s.Svc.Store.Audit(r.Context(), p.WorkspaceID, p.Role+":"+p.Name, action, target, details, requestID(r))
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	s.Sessions.Clear(w)
	w.WriteHeader(204)
}

func (s *Server) me(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	writeJSON(w, 200, map[string]string{"role": p.Role, "name": p.Name, "workspace_id": p.WorkspaceID})
}

func (s *Server) catalog(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"bundle_version": s.Svc.Engine.Version(), "policies": s.Svc.Engine.Policies(),
		"note": "Proposed baseline, not a CIS certification."})
}

func (s *Server) settings(w http.ResponseWriter, r *http.Request) {
	p := s.Svc.Proc
	writeJSON(w, 200, map[string]any{
		"retention_days": p.RetentionDays, "policy_bundle": s.Svc.Engine.Version(), "baseline": s.Svc.Baseline.Name,
		"integrations": map[string]any{
			"github_app": map[string]any{"configured": s.Svc.GitHub != nil, "allowed_repositories": p.AllowedRepos, "verified": false},
			"neo4j":      map[string]any{"configured": p.Neo4jURL != ""},
			"aws_live":   map[string]any{"configured": p.AWSProfile != "" || p.AWSHomeRegion != "", "status": "LIVE_NOT_VALIDATED unless a documented live smoke test exists"},
		},
	})
}

func (s *Server) audit(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	if !p.CanWrite() {
		s.fail(w, r, service.ErrForbidden)
		return
	}
	limit, err := intQuery(r, "limit", 50, 1, 100)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	ev, err := s.Svc.Store.ListAudit(r.Context(), p.WorkspaceID, limit)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if ev == nil {
		ev = []store.AuditEvent{}
	}
	writeJSON(w, 200, map[string]any{"items": ev})
}

// ---- sources / imports ---------------------------------------------------------------

func (s *Server) listSources(w http.ResponseWriter, r *http.Request) {
	src, err := s.Svc.Store.ListSources(r.Context(), principal(r).WorkspaceID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"items": src})
}

func (s *Server) createSource(w http.ResponseWriter, r *http.Request) {
	var req service.CreateSourceRequest
	if err := decode(w, r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	src, err := s.Svc.CreateSource(r.Context(), principal(r), req)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 201, src)
}

func (s *Server) importTerraform(w http.ResponseWriter, r *http.Request) {
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		s.fail(w, r, redact.NewSafe("UNSUPPORTED_MEDIA_TYPE", "Content-Type must be application/json", false, nil))
		return
	}
	if r.ContentLength > maxImportBody {
		writeError(w, r, 413, "PLAN_TOO_LARGE", "plan exceeds the size limit", false)
		return
	}
	body := http.MaxBytesReader(w, r.Body, maxImportBody+1)
	im, err := s.Svc.ImportPlan(r.Context(), principal(r), body, r.URL.Query().Get("repository"), r.URL.Query().Get("workspace"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 201, map[string]any{"import_id": im.ID, "resource_count": im.ResourceCount, "format_version": im.FormatVersion,
		"summary": im.Summary, "coverage": im.Coverage})
}

// importKubernetes accepts one multi-document YAML stream of manifests (E1).
func (s *Server) importKubernetes(w http.ResponseWriter, r *http.Request) {
	ct := r.Header.Get("Content-Type")
	if !strings.HasPrefix(ct, "application/yaml") && !strings.HasPrefix(ct, "application/x-yaml") && !strings.HasPrefix(ct, "text/yaml") {
		s.fail(w, r, redact.NewSafe("UNSUPPORTED_MEDIA_TYPE", "Content-Type must be application/yaml", false, nil))
		return
	}
	if r.ContentLength > maxImportBody {
		writeError(w, r, 413, "MANIFESTS_TOO_LARGE", "manifests exceed the size limit", false)
		return
	}
	body := http.MaxBytesReader(w, r.Body, maxImportBody+1)
	im, err := s.Svc.ImportManifests(r.Context(), principal(r), body, r.URL.Query().Get("repository"), r.URL.Query().Get("workspace"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 201, map[string]any{"import_id": im.ID, "resource_count": im.ResourceCount, "format_version": im.FormatVersion,
		"summary": im.Summary, "coverage": im.Coverage})
}

// ---- scans ------------------------------------------------------------------------

func (s *Server) createScan(w http.ResponseWriter, r *http.Request) {
	var req service.CreateScanRequest
	if err := decode(w, r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	sc, created, err := s.Svc.CreateScan(r.Context(), principal(r), req, r.Header.Get("Idempotency-Key"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if !created {
		w.Header().Set("Idempotent-Replayed", "true")
	}
	w.Header().Set("Location", "/api/v1/scans/"+sc.ID)
	writeJSON(w, 202, map[string]any{"scan_id": sc.ID, "status": sc.Status})
}

func (s *Server) listScans(w http.ResponseWriter, r *http.Request) {
	limit, err := intQuery(r, "limit", 50, 1, 100)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	p, err := s.Svc.Store.ListScans(r.Context(), principal(r).WorkspaceID, r.URL.Query().Get("cursor"), limit)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, p)
}

func (s *Server) getScan(w http.ResponseWriter, r *http.Request) {
	id, err := idParam(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	sc, err := s.Svc.Store.GetScan(r.Context(), principal(r).WorkspaceID, id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, sc)
}

func (s *Server) cancelScan(w http.ResponseWriter, r *http.Request) {
	id, err := idParam(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	sc, err := s.Svc.CancelScan(r.Context(), principal(r), id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 202, map[string]any{"scan_id": sc.ID, "status": sc.Status, "cancel_requested": sc.CancelRequested})
}

func (s *Server) listResources(w http.ResponseWriter, r *http.Request) {
	id, err := idParam(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	limit, err := intQuery(r, "limit", 50, 1, 100)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	q := r.URL.Query()
	f := store.ResourceFilter{Type: redact.Truncate(q.Get("type"), 64), Region: redact.Truncate(q.Get("region"), 32), Query: redact.Truncate(q.Get("q"), 128)}
	p, err := s.Svc.Store.ListResources(r.Context(), principal(r).WorkspaceID, id, f, q.Get("cursor"), limit)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, p)
}

var severities = map[string]bool{"": true, "low": true, "medium": true, "high": true, "critical": true}
var lifecycles = map[string]bool{"": true, "active": true, "NEW": true, "PERSISTING": true, "RESOLVED": true, "NOT_REASSESSED": true}

func (s *Server) listFindings(w http.ResponseWriter, r *http.Request) {
	id, err := idParam(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	limit, err := intQuery(r, "limit", 50, 1, 100)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	q := r.URL.Query()
	f := store.FindingFilter{Severity: q.Get("severity"), Lifecycle: q.Get("status"), PolicyID: redact.Truncate(q.Get("policy_id"), 32)}
	if !severities[f.Severity] || !lifecycles[f.Lifecycle] {
		s.fail(w, r, redact.NewSafe("INVALID_PARAMETER", "unknown severity or status filter", false, nil))
		return
	}
	p, err := s.Svc.Store.ListFindings(r.Context(), principal(r).WorkspaceID, id, f, q.Get("cursor"), limit)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, p)
}

func (s *Server) listGaps(w http.ResponseWriter, r *http.Request) {
	id, err := idParam(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	g, err := s.Svc.Store.Gaps(r.Context(), principal(r).WorkspaceID, id, 1000)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"items": g, "note": "UNKNOWN and ERROR are coverage gaps; they are not findings and not passes."})
}

func (s *Server) getGraph(w http.ResponseWriter, r *http.Request) {
	id, err := idParam(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	maxNodes, err := intQuery(r, "max_nodes", 150, 1, 500)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	v, err := s.Svc.Store.Graph(r.Context(), principal(r).WorkspaceID, id, redact.Truncate(r.URL.Query().Get("center"), 512), maxNodes)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, v)
}

func (s *Server) getPaths(w http.ResponseWriter, r *http.Request) {
	id, err := idParam(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	q := r.URL.Query()
	mc := domain.Confidence(q.Get("min_confidence"))
	if mc != "" && mc.Rank() == 0 {
		s.fail(w, r, redact.NewSafe("INVALID_PARAMETER", "min_confidence must be HIGH, MEDIUM or LOW", false, nil))
		return
	}
	v, err := s.Svc.Store.Paths(r.Context(), principal(r).WorkspaceID, id, store.PathFilter{MinConfidence: mc, Destination: redact.Truncate(q.Get("destination"), 512)})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, v)
}

func (s *Server) getChokePoints(w http.ResponseWriter, r *http.Request) {
	id, err := idParam(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	st, cps, err := s.Svc.Store.ChokePoints(r.Context(), principal(r).WorkspaceID, id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"graph_state": st, "items": cps, "disclaimer": paths.Disclaimer})
}

func (s *Server) export(w http.ResponseWriter, r *http.Request) {
	id, err := idParam(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	format := r.URL.Query().Get("format")
	if format != "" && format != "json" && format != "csv" {
		s.fail(w, r, redact.NewSafe("INVALID_PARAMETER", "format must be json or csv", false, nil))
		return
	}
	data, err := s.Svc.Store.Export(r.Context(), principal(r).WorkspaceID, id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	p := principal(r)
	s.auditLog(r, p, "scan.export", id, map[string]any{"format": format})
	if format == "csv" {
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="cspm-findings-`+id+`.csv"`)
		cw := csv.NewWriter(w)
		_ = cw.Write([]string{"policy_id", "severity", "priority_min", "priority_max", "confidence", "lifecycle", "resource_key", "resource_type", "title", "reason_code"})
		for _, f := range data.Findings {
			_ = cw.Write([]string{csvSafe(f.PolicyID), string(f.Severity), strconv.Itoa(f.Priority.Min), strconv.Itoa(f.Priority.Max), string(f.Confidence),
				string(f.Lifecycle), csvSafe(f.ResourceKey), csvSafe(f.ResourceType), csvSafe(f.Title), csvSafe(f.ReasonCode)})
		}
		cw.Flush()
		return
	}
	w.Header().Set("Content-Disposition", `attachment; filename="cspm-export-`+id+`.json"`)
	writeJSON(w, 200, data)
}

// csvSafe neutralizes spreadsheet formula injection and masks secrets.
func csvSafe(s string) string {
	s = redact.String(s)
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

func (s *Server) getFinding(w http.ResponseWriter, r *http.Request) {
	id, err := idParam(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	f, err := s.Svc.Store.GetFinding(r.Context(), principal(r).WorkspaceID, id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"finding": f.Finding, "scan_id": f.ScanID, "snapshot_id": f.SnapshotID, "provider": f.Provider})
}

// ---- drift / proposals ---------------------------------------------------------------

func (s *Server) createDrift(w http.ResponseWriter, r *http.Request) {
	var req service.DriftRequest
	if err := decode(w, r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	id, err := s.Svc.CreateDrift(r.Context(), principal(r), req)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.Header().Set("Location", "/api/v1/drift/comparisons/"+id)
	writeJSON(w, 202, map[string]string{"comparison_id": id, "job_id": id})
}

func (s *Server) getDrift(w http.ResponseWriter, r *http.Request) {
	id, err := idParam(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	d, err := s.Svc.Store.GetDrift(r.Context(), principal(r).WorkspaceID, id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, d)
}

func (s *Server) createProposal(w http.ResponseWriter, r *http.Request) {
	id, err := idParam(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var req service.ProposalRequest
	if err := decode(w, r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	rec, err := s.Svc.CreateProposal(r.Context(), principal(r), id, req)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.Header().Set("Location", "/api/v1/proposals/"+rec.ID)
	writeJSON(w, 202, map[string]string{"proposal_id": rec.ID, "state": rec.State})
}

func (s *Server) getProposal(w http.ResponseWriter, r *http.Request) {
	id, err := idParam(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	rec, err := s.Svc.Store.GetProposal(r.Context(), principal(r).WorkspaceID, id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var doc map[string]any
	_ = json.Unmarshal(rec.Document, &doc)
	writeJSON(w, 200, map[string]any{"id": rec.ID, "finding_id": rec.FindingID, "state": rec.State, "proposal": doc})
}

func (s *Server) getProposalDiff(w http.ResponseWriter, r *http.Request) {
	id, err := idParam(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	p, _, err := s.Svc.LoadProposal(r.Context(), principal(r).WorkspaceID, id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "text/x-diff; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="cspm-`+id+`.diff"`)
	w.Header().Set("X-Patch-Hash", p.PatchHash)
	w.WriteHeader(200)
	_, _ = w.Write([]byte(p.Diff)) //nolint:gosec // served as text/x-diff with nosniff and CSP default-src 'none'; never rendered as HTML
}

func (s *Server) approveProposal(w http.ResponseWriter, r *http.Request) {
	id, err := idParam(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var req service.ApproveRequest
	if err := decode(w, r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	p, err := s.Svc.ApproveProposal(r.Context(), principal(r), id, req)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"proposal_id": p.ID, "state": p.State, "approval_expires_at": p.ApprovalExpiresAt})
}

func (s *Server) publishProposal(w http.ResponseWriter, r *http.Request) {
	id, err := idParam(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var req service.PublishRequest
	if err := decode(w, r, &req); err != nil {
		s.fail(w, r, err)
		return
	}
	p, err := s.Svc.PublishProposal(r.Context(), principal(r), id, req)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, 200, map[string]any{"proposal_id": p.ID, "state": p.State, "pr_ref": p.PRRef})
}
