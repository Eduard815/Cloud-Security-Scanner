// Package scan runs the scan pipeline on collected records: normalize, build
// context, evaluate policies, derive findings with priority, confidence and
// lifecycle, build the graph and potential paths. It performs no I/O: the CLI
// prints the result, the worker persists it.
package scan

import (
	"context"
	"fmt"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"cloud-security-scanner/internal/config"
	"cloud-security-scanner/internal/domain"
	"cloud-security-scanner/internal/graph"
	"cloud-security-scanner/internal/normalize"
	"cloud-security-scanner/internal/paths"
	"cloud-security-scanner/internal/policy"
	"cloud-security-scanner/internal/score"
)

// Input of one scan run.
type Input struct {
	Workspace  string
	SnapshotID string
	Provider   string // aws | terraform
	Scope      string // account id or terraform repository/workspace
	Records    []domain.RawRecord
	Coverage   domain.Coverage
	Baseline   *config.Baseline
	Previous   *Previous
	Now        time.Time
	PathQuery  *paths.Query
}

// Previous is the state of the last snapshot of the same source.
type Previous struct {
	Complete     bool
	Findings     []domain.Finding
	ResourceKeys map[string]string // key -> type
}

// Counts summarize evaluations (coverage rules counted separately).
type Counts struct {
	Pass          int      `json:"pass"`
	Fail          int      `json:"fail"`
	Unknown       int      `json:"unknown"`
	NotApplicable int      `json:"not_applicable"`
	Error         int      `json:"error"`
	CoverageFail  int      `json:"coverage_fail"`
	Compliance    *float64 `json:"compliance"` // PASS/(PASS+FAIL); nil when the denominator is 0
	Denominator   int      `json:"denominator"`
	Resources     int      `json:"resources"`
	Findings      int      `json:"findings"`
}

// Gap is an UNKNOWN or ERROR evaluation: shown as a coverage gap, never as a finding.
type Gap struct {
	ResourceKey string        `json:"resource_key"`
	PolicyID    string        `json:"policy_id"`
	Status      domain.Status `json:"status"`
	ReasonCode  string        `json:"reason_code"`
	Fields      []string      `json:"fields,omitempty"`
}

// Result of a scan run.
type Result struct {
	SnapshotID    string              `json:"snapshot_id"`
	Workspace     string              `json:"workspace"`
	Provider      string              `json:"provider"`
	Scope         string              `json:"scope"`
	Status        domain.ScanStatus   `json:"status"`
	PolicyVersion string              `json:"policy_version"`
	ScoreVersion  string              `json:"score_version"`
	Resources     []domain.Resource   `json:"resources"`
	Relations     []domain.Relation   `json:"relations"`
	Evaluations   []domain.Evaluation `json:"evaluations"`
	Findings      []domain.Finding    `json:"findings"`
	Gaps          []Gap               `json:"coverage_gaps"`
	Coverage      domain.Coverage     `json:"coverage"`
	Counts        Counts              `json:"counts"`
	Paths         paths.Outcome       `json:"potential_paths"`
	Notes         []string            `json:"notes,omitempty"`
	Graph         *graph.Graph        `json:"-"`
	CompletedAt   time.Time           `json:"completed_at"`
}

// Pipeline holds the stateless components.
type Pipeline struct {
	Normalizer *normalize.Normalizer
	Engine     *policy.Engine
	Workers    int
	// Progress is called at each phase transition (optional).
	Progress func(domain.ScanStatus)
}

// New returns a pipeline with the given engine.
func New(e *policy.Engine) *Pipeline {
	return &Pipeline{Normalizer: normalize.New(), Engine: e, Workers: runtime.NumCPU()}
}

func (p *Pipeline) phase(s domain.ScanStatus) {
	if p.Progress != nil {
		p.Progress(s)
	}
}

// Run executes normalize -> evaluate -> findings -> graph -> paths.
func (p *Pipeline) Run(ctx context.Context, in Input) (*Result, error) {
	if in.Baseline == nil {
		return nil, fmt.Errorf("baseline required")
	}
	if in.Now.IsZero() {
		in.Now = time.Now()
	}
	in.Now = in.Now.UTC()
	res := &Result{SnapshotID: in.SnapshotID, Workspace: in.Workspace, Provider: in.Provider, Scope: in.Scope,
		PolicyVersion: p.Engine.Version(), ScoreVersion: score.Version, Coverage: append(domain.Coverage(nil), in.Coverage...)}

	p.phase(domain.ScanNormalizing)
	resources, cov, notes, err := p.normalize(ctx, in.Records)
	if err != nil {
		return nil, err
	}
	res.Coverage = append(res.Coverage, cov...)
	res.Coverage = res.Coverage.Sorted()
	res.Notes = append(res.Notes, notes...)
	res.Resources = resources

	decl := make(map[string]config.Declarations, len(resources))
	for _, r := range resources {
		decl[r.Key] = in.Baseline.Declare(r)
	}
	scps, rcps := in.Baseline.OrgStatements()
	g := graph.BuildWith(in.SnapshotID, resources, func(r domain.Resource) bool { return decl[r.Key].Sensitive }, in.Now,
		graph.Options{SCPs: scps, RCPs: rcps})

	p.phase(domain.ScanEvaluating)
	evals, err := p.evaluate(ctx, in, resources, decl, res.Coverage)
	if err != nil {
		return nil, err
	}
	res.Evaluations = evals

	byKey := make(map[string]*domain.Resource, len(resources))
	for i := range resources {
		byKey[resources[i].Key] = &resources[i]
	}
	exposure := Exposure(g)
	active := map[string]bool{}
	for _, ev := range evals {
		switch ev.Status {
		case domain.StatusFail:
			f := p.finding(in, ev, byKey[ev.ResourceKey], decl, exposure)
			active[f.Fingerprint] = true
			res.Findings = append(res.Findings, f)
		case domain.StatusUnknown, domain.StatusError:
			res.Gaps = append(res.Gaps, Gap{ResourceKey: ev.ResourceKey, PolicyID: ev.PolicyID, Status: ev.Status, ReasonCode: ev.ReasonCode, Fields: ev.MissingFields})
		}
	}
	complete := res.Coverage.Complete()
	res.Findings = append(res.Findings, lifecycle(in, res.Findings, evals, byKey, res.Coverage, complete)...)
	sort.SliceStable(res.Findings, func(i, j int) bool {
		a, b := res.Findings[i], res.Findings[j]
		if a.Priority.Max != b.Priority.Max {
			return a.Priority.Max > b.Priority.Max
		}
		if a.ResourceKey != b.ResourceKey {
			return a.ResourceKey < b.ResourceKey
		}
		return a.PolicyID < b.PolicyID
	})

	g.AddFindings(activeFindings(res.Findings))
	res.Graph = g
	res.Relations = g.Relations
	prio := map[string]domain.ScoreRange{}
	for _, f := range res.Findings {
		if f.Lifecycle == domain.LifecycleResolved {
			continue
		}
		prio[f.ResourceKey] = score.MaxRange(prio[f.ResourceKey], f.Priority)
	}
	q := paths.DefaultQuery()
	if in.PathQuery != nil {
		q = *in.PathQuery
	}
	out, err := paths.Find(ctx, g, q, prio)
	if err != nil {
		return nil, err
	}
	res.Paths = out
	res.Counts = count(evals, res.Findings, len(resources))
	if complete && len(notesErrors(res.Coverage)) == 0 {
		res.Status = domain.ScanCompleted
	} else {
		res.Status = domain.ScanPartial
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	p.phase(domain.ScanPublishing)
	res.CompletedAt = in.Now
	return res, nil
}

func notesErrors(c domain.Coverage) []domain.CoverageEntry {
	var out []domain.CoverageEntry
	for _, e := range c {
		if e.Status == domain.CoverageError {
			out = append(out, e)
		}
	}
	return out
}

func (p *Pipeline) normalize(ctx context.Context, recs []domain.RawRecord) ([]domain.Resource, domain.Coverage, []string, error) {
	var out []domain.Resource
	seen := map[string]bool{}
	unsupported := map[string]int{}
	invalid := 0
	var notes []string
	for i, rec := range recs {
		if i%256 == 0 && ctx.Err() != nil {
			return nil, nil, nil, ctx.Err()
		}
		r, _, err := p.Normalizer.Normalize(rec)
		if err != nil {
			if strings.Contains(err.Error(), normalize.ErrUnsupportedType.Error()) {
				unsupported[rec.Type]++
			} else {
				invalid++
			}
			continue
		}
		if seen[r.Key] {
			notes = append(notes, "duplicate resource key ignored: "+r.Key)
			continue
		}
		seen[r.Key] = true
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	var cov domain.Coverage
	types := make([]string, 0, len(unsupported))
	for t := range unsupported {
		types = append(types, t)
	}
	sort.Strings(types)
	for _, t := range types {
		cov = append(cov, domain.CoverageEntry{Collector: "normalize:" + t, Region: "-", Status: domain.CoverageUnsupported, Count: unsupported[t], Detail: "type has no schema; not evaluated"})
	}
	if invalid > 0 {
		cov = append(cov, domain.CoverageEntry{Collector: "normalize", Region: "-", Status: domain.CoverageError, Count: invalid, ErrorCode: "INVALID_RECORD", Detail: "records rejected by the normalizer"})
	}
	return out, cov, notes, nil
}

// Context builds the policy context for one resource.
func Context(in Input, r domain.Resource, d config.Declarations, refs []string, refsComplete bool) map[string]any {
	b := in.Baseline
	c := map[string]any{
		"source":                        in.Provider,
		"account_id":                    accountOf(in, r),
		"declared_private":              d.Private,
		"declared_public":               d.Public,
		"critical":                      d.Critical,
		"criticality":                   d.Criticality,
		"sensitive":                     d.Sensitive,
		"require_owner_tag":             b.RequireOwnerTag,
		"owner_tag_key":                 b.OwnerTagKey,
		"account_bpa_required":          b.AccountPublicAccessBlockReq,
		"approved_ingress_cidrs":        anyList(b.ApprovedIngressCIDRs),
		"allowed_s3_encryption":         anyList(b.AllowedS3Encryption),
		"require_boundary":              r.Type == "aws.iam.role" && b.RequiresBoundary(r),
		"allowed_trust_principal_types": anyList(b.AllowedTrustPrincipalTypes),
		"trusted_account_ids":           anyList(b.TrustedAccountIDs),
		"require_deletion_protection":   b.RequiresDeletionProtection(d),
		"designated_trail":              r.Type == "aws.cloudtrail.trail" && containsStr(b.DesignatedTrails, trailName(r)),
		"require_multi_region_trail":    r.Type == "aws.cloudtrail.trail" && b.RequireMultiRegionTrail && containsStr(b.DesignatedTrails, trailName(r)),
		"require_log_file_validation":   b.RequireLogFileValidation,
		"unresolved_refs":               anyList(refs),
		"refs_inventory_complete":       refsComplete,
	}
	if b.MinBackupRetentionDays != nil {
		c["min_backup_retention_days"] = *b.MinBackupRetentionDays
	}
	for k, v := range map[string]*int{"min_password_length": b.MinPasswordLength, "min_password_reuse_prevention": b.MinPasswordReusePrevention,
		"max_access_key_age_days": b.MaxAccessKeyAgeDays} {
		if v != nil {
			c[k] = *v
		}
	}
	if b.EKSRequiredLogTypes != nil {
		c["eks_required_log_types"] = anyList(b.EKSRequiredLogTypes)
	}
	if strings.HasPrefix(r.Type, "k8s.") {
		c["system_namespace"] = b.SystemNamespace(namespaceOf(r))
		c["approved_admin_subjects"] = anyList(b.KubernetesAdminSubjects)
	}
	return c
}

// namespaceOf returns the namespace of a Kubernetes resource: its region, or
// its own name for a namespace record.
func namespaceOf(r domain.Resource) string {
	if r.Type == "k8s.namespace" {
		if n, ok := r.Attributes["name"].(string); ok {
			return n
		}
	}
	return r.Region
}

func accountOf(in Input, r domain.Resource) string {
	if in.Provider == "aws" {
		return r.ScopeID
	}
	return ""
}

func trailName(r domain.Resource) string {
	if n, ok := r.Attributes["name"].(string); ok {
		return n
	}
	return r.Name
}

type job struct {
	r   domain.Resource
	ctx map[string]any
}

func (p *Pipeline) evaluate(ctx context.Context, in Input, resources []domain.Resource, decl map[string]config.Declarations, cov domain.Coverage) ([]domain.Evaluation, error) {
	keys := make(map[string]bool, len(resources))
	for _, r := range resources {
		keys[r.Key] = true
	}
	jobs := make([]job, 0, len(resources)+len(cov))
	for _, r := range resources {
		refs, complete := unresolved(in, r, keys, cov)
		jobs = append(jobs, job{r: r, ctx: Context(in, r, decl[r.Key], refs, complete)})
	}
	for _, r := range coverageResources(in, cov) {
		jobs = append(jobs, job{r: r, ctx: map[string]any{"source": in.Provider}})
	}
	results := make([][]domain.Evaluation, len(jobs))
	workers := p.Workers
	if workers < 1 {
		workers = 1
	}
	ch := make(chan int)
	var wg sync.WaitGroup
	var firstErr error
	var mu sync.Mutex
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range ch {
				evs, err := p.Engine.Evaluate(ctx, jobs[i].r, jobs[i].ctx)
				if err != nil {
					mu.Lock()
					if firstErr == nil {
						firstErr = err
					}
					mu.Unlock()
					continue
				}
				results[i] = evs
			}
		}()
	}
	for i := range jobs {
		if ctx.Err() != nil {
			break
		}
		ch <- i
	}
	close(ch)
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if firstErr != nil {
		return nil, firstErr
	}
	var out []domain.Evaluation
	for _, r := range results {
		out = append(out, r...)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].ResourceKey != out[j].ResourceKey {
			return out[i].ResourceKey < out[j].ResourceKey
		}
		return out[i].PolicyID < out[j].PolicyID
	})
	return out, nil
}

// unresolved lists network references of a live instance that are not in the
// snapshot; complete reports whether the EC2 inventory of its region is complete.
func unresolved(in Input, r domain.Resource, keys map[string]bool, cov domain.Coverage) ([]string, bool) {
	if in.Provider != "aws" || r.Type != "aws.ec2.instance" {
		return nil, false
	}
	var refs []string
	links, _ := r.Attributes["links"].(map[string]any)
	for _, k := range []string{"subnet", "vpc"} {
		if s, ok := links[k].(string); ok && s != "" && !keys[s] {
			refs = append(refs, s)
		}
	}
	for _, s := range toStrings(links["security_groups"]) {
		if !keys[s] {
			refs = append(refs, s)
		}
	}
	sort.Strings(refs)
	return refs, cov.CompleteFor("aws.ec2", r.Region)
}

// liveCollectorPrefix is the coverage collector prefix of each collected provider.
var liveCollectorPrefix = map[string]string{"aws": "aws.", "kubernetes": "k8s.", "azure": "azure."}

// coverageResources turns collector coverage entries into cspm.coverage resources for COVER-01.
func coverageResources(in Input, cov domain.Coverage) []domain.Resource {
	prefix, ok := liveCollectorPrefix[in.Provider]
	if !ok {
		return nil
	}
	var out []domain.Resource
	for _, e := range cov {
		if !strings.HasPrefix(e.Collector, prefix) {
			continue
		}
		known := domain.FieldKnown
		key := "coverage:" + in.Scope + ":" + e.Collector + ":" + e.Region
		out = append(out, domain.Resource{
			Key: key, Provider: "cspm", ScopeID: in.Scope, Region: e.Region, Type: "cspm.coverage", NativeID: key, Name: e.Collector + " " + e.Region,
			Attributes: map[string]any{"collector": e.Collector, "region": e.Region, "status": string(e.Status),
				"required": in.Baseline.CollectorRequired(e.Collector), "error_code": e.ErrorCode},
			FieldStates: map[string]domain.FieldState{"collector": known, "region": known, "status": known, "required": known, "error_code": known},
		})
	}
	return out
}

// Exposure computes the E factor for every node from the graph (SPEC §10).
func Exposure(g *graph.Graph) map[string]domain.Int {
	out := map[string]domain.Int{}
	for _, r := range g.Out(graph.ExternalKey) {
		if r.Kind != graph.RelExposedTo {
			continue
		}
		if r.State == domain.RelObserved {
			out[r.To] = domain.Exact(2)
		} else if _, ok := out[r.To]; !ok {
			out[r.To] = domain.Range(0, 2)
		}
	}
	// Indirect reachability through path relations (BFS, at most 5 relations).
	type item struct {
		key     string
		depth   int
		certain bool
	}
	var queue []item
	for k, v := range out {
		queue = append(queue, item{k, 1, v.Known})
	}
	sort.Slice(queue, func(i, j int) bool { return queue[i].key < queue[j].key })
	best := map[string]bool{}
	for len(queue) > 0 {
		it := queue[0]
		queue = queue[1:]
		if it.depth >= 5 {
			continue
		}
		for _, r := range g.Out(it.key) {
			if !graph.IsPathKind(r.Kind) {
				continue
			}
			certain := it.certain && r.State != domain.RelUnknown
			if cur, ok := out[r.To]; ok && (cur.Known || !certain) {
				continue
			}
			if certain {
				out[r.To] = domain.Exact(1)
			} else {
				out[r.To] = domain.Range(0, 1)
			}
			if !best[r.To+boolKey(certain)] {
				best[r.To+boolKey(certain)] = true
				queue = append(queue, item{r.To, it.depth + 1, certain})
			}
		}
	}
	return out
}

func boolKey(b bool) string {
	if b {
		return "#1"
	}
	return "#0"
}

func (p *Pipeline) finding(in Input, ev domain.Evaluation, r *domain.Resource, decl map[string]config.Declarations, exposure map[string]domain.Int) domain.Finding {
	pol, _ := p.Engine.Policy(ev.PolicyID)
	e, ok := exposure[ev.ResourceKey]
	if !ok {
		e = domain.Exact(0)
	}
	c := score.Criticality("")
	name, rtype := ev.ResourceKey, ev.ResourceType
	observed := in.Now
	source := in.Provider
	values := map[string]any{}
	conf := domain.ConfidenceHigh
	if r != nil {
		c = score.Criticality(decl[r.Key].Criticality)
		name = r.Name
		observed = r.Provenance.ObservedAt
		source = r.Provenance.Collector + ":" + r.Provenance.Operation
		for _, f := range ev.Fields {
			if r.FieldStates[f] == domain.FieldKnown {
				if v, ok := normalize.GetPath(r.Attributes, f); ok {
					values[f] = v
				}
			}
			if containsStr(r.Derived, f) {
				conf = domain.ConfidenceMedium
			}
		}
	}
	// A rule that decided on a documented API default (not a value read from the
	// object) says so in its evidence; the finding is then MEDIUM confidence.
	if d, ok := ev.Evidence["defaulted"].(bool); ok && d {
		conf = domain.ConfidenceMedium
	}
	f := domain.Finding{
		Fingerprint: domain.Fingerprint(in.Workspace, in.Scope, ev.ResourceKey, ev.PolicyID, ev.PolicyVersion),
		ResourceKey: ev.ResourceKey, ResourceType: rtype, ResourceName: name,
		PolicyID: ev.PolicyID, PolicyVersion: ev.PolicyVersion, Severity: ev.Severity,
		Priority:   score.Finding(ev.Severity, e, c, domain.Exact(0)),
		Confidence: conf, Lifecycle: domain.LifecycleNew, ReasonCode: ev.ReasonCode,
		RemediationTemplateID: ev.RemediationTemplateID,
		Evidence: domain.Evidence{FieldPaths: ev.Fields, Values: values, ObservedAt: observed, Source: source,
			Confidence: conf, Details: ev.Evidence},
		FirstSeen: in.Now, LastSeen: in.Now,
	}
	if pol != nil {
		f.Title = pol.Title
		f.Recommendation = pol.Recommendation
		f.Evidence.Expected = pol.Description
	}
	if in.Previous != nil {
		for _, pf := range in.Previous.Findings {
			if pf.Fingerprint == f.Fingerprint && pf.Lifecycle != domain.LifecycleResolved {
				f.Lifecycle = domain.LifecyclePersisting
				f.FirstSeen = pf.FirstSeen
				break
			}
		}
	}
	return f
}

// lifecycle carries forward previous findings that are no longer FAIL:
// RESOLVED only with PASS in a complete snapshot or confirmed disappearance;
// otherwise NOT_REASSESSED (a partial scan never closes findings).
func lifecycle(in Input, current []domain.Finding, evals []domain.Evaluation, byKey map[string]*domain.Resource, cov domain.Coverage, complete bool) []domain.Finding {
	if in.Previous == nil {
		return nil
	}
	now := map[string]bool{}
	for _, f := range current {
		now[f.Fingerprint] = true
	}
	status := map[string]domain.Status{}
	for _, e := range evals {
		status[e.ResourceKey+"|"+e.PolicyID] = e.Status
	}
	var out []domain.Finding
	for _, pf := range in.Previous.Findings {
		if now[pf.Fingerprint] || pf.Lifecycle == domain.LifecycleResolved {
			continue
		}
		f := pf
		f.ID = ""
		st, evaluated := status[pf.ResourceKey+"|"+pf.PolicyID]
		_, present := byKey[pf.ResourceKey]
		switch {
		case present && evaluated && complete && (st == domain.StatusPass || st == domain.StatusNotApplicable):
			f.Lifecycle = domain.LifecycleResolved
			f.LastSeen = in.Now
		case !present && complete && typeInventoryComplete(cov, pf.ResourceType):
			f.Lifecycle = domain.LifecycleResolved
			f.LastSeen = in.Now
		default:
			f.Lifecycle = domain.LifecycleNotReassessed
		}
		out = append(out, f)
	}
	return out
}

func typeInventoryComplete(cov domain.Coverage, typ string) bool {
	// "aws.s3.bucket" -> collector "aws.s3", "k8s.workload" -> "k8s.workload";
	// terraform imports and manifest sets are complete by construction.
	parts := strings.Split(typ, ".")
	if len(parts) < 2 {
		return false
	}
	collector := parts[0] + "." + parts[1]
	found := false
	for _, e := range cov {
		manifest := strings.HasPrefix(e.Collector, "manifests:")
		if e.Collector == collector || strings.HasPrefix(e.Collector, "terraform:") || manifest {
			found = true
			// Skipped Secret/ConfigMap documents are not evaluated types; a parse
			// error, however, may hide objects and keeps the inventory incomplete.
			if e.Status != domain.CoverageComplete && e.Status != domain.CoverageUnsupported && (!manifest || e.Status != domain.CoverageSkipped) {
				return false
			}
		}
	}
	return found
}

func activeFindings(fs []domain.Finding) []domain.Finding {
	var out []domain.Finding
	for _, f := range fs {
		if f.Lifecycle != domain.LifecycleResolved {
			out = append(out, f)
		}
	}
	return out
}

func count(evals []domain.Evaluation, fs []domain.Finding, resources int) Counts {
	c := Counts{Resources: resources}
	for _, e := range evals {
		if e.CoverageRule {
			if e.Status == domain.StatusFail {
				c.CoverageFail++
			}
			continue
		}
		switch e.Status {
		case domain.StatusPass:
			c.Pass++
		case domain.StatusFail:
			c.Fail++
		case domain.StatusUnknown:
			c.Unknown++
		case domain.StatusNotApplicable:
			c.NotApplicable++
		case domain.StatusError:
			c.Error++
		}
	}
	c.Denominator = c.Pass + c.Fail
	if c.Denominator > 0 {
		v := float64(c.Pass) / float64(c.Denominator)
		c.Compliance = &v
	}
	for _, f := range fs {
		if f.Lifecycle != domain.LifecycleResolved {
			c.Findings++
		}
	}
	return c
}

func anyList(s []string) []any {
	out := make([]any, len(s))
	for i, x := range s {
		out[i] = x
	}
	return out
}

func toStrings(v any) []string {
	switch t := v.(type) {
	case []string:
		return t
	case []any:
		out := make([]string, 0, len(t))
		for _, x := range t {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func containsStr(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
