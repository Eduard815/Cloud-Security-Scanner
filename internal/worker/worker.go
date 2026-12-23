// Package worker claims jobs from PostgreSQL and runs them: scans (collect,
// normalize, evaluate, stage, publish), graph projections and path analysis,
// drift comparisons and remediation proposals. Every write is fenced by the
// job's token, so a worker whose lease expired cannot overwrite a newer attempt.
package worker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
	"k8s.io/client-go/kubernetes"

	awscol "cloud-security-scanner/internal/collect/aws"
	azcol "cloud-security-scanner/internal/collect/azure"
	"cloud-security-scanner/internal/collect/fixture"
	k8scol "cloud-security-scanner/internal/collect/k8s"
	"cloud-security-scanner/internal/config"
	"cloud-security-scanner/internal/domain"
	"cloud-security-scanner/internal/drift"
	"cloud-security-scanner/internal/graph"
	"cloud-security-scanner/internal/paths"
	"cloud-security-scanner/internal/policy"
	"cloud-security-scanner/internal/redact"
	"cloud-security-scanner/internal/reeval"
	"cloud-security-scanner/internal/remediate"
	"cloud-security-scanner/internal/scan"
	"cloud-security-scanner/internal/service"
	"cloud-security-scanner/internal/store"
	"cloud-security-scanner/internal/telemetry"
	awsfixtures "cloud-security-scanner/lab/fixtures/aws"
	azurefixtures "cloud-security-scanner/lab/fixtures/azure"
)

// Worker runs jobs.
type Worker struct {
	Store     *store.PG
	Svc       *service.Service
	Engine    *policy.Engine
	Baseline  *config.Baseline
	Metrics   *telemetry.Metrics
	Log       *slog.Logger
	ID        string
	Slots     int
	Lease     time.Duration
	Poll      time.Duration
	Retention time.Duration
	// AWS returns the SDK client factory for LIVE scans (credentials from the
	// default chain); nil means LIVE scans fail with LIVE_NOT_CONFIGURED.
	AWS func(ctx context.Context) (awscol.Factory, error)
	// Kubernetes returns a read-only client for an allowed kubeconfig context
	// (E1); nil means Kubernetes LIVE scans fail with LIVE_NOT_CONFIGURED.
	Kubernetes func(context string) (kubernetes.Interface, error)
	// Azure returns a Resource Graph querier (E2); nil means LIVE_NOT_CONFIGURED.
	Azure func() (azcol.Querier, error)
	// Terraform configures the restricted runner of remediation proposals (binary,
	// provider mirror, plugin cache). Without a mirror, validate and re-planning are SKIPPED.
	Terraform remediate.ValidateOptions
	Neo4j     neo4j.DriverWithContext // optional
	Neo4jDB   string
	PathQ     paths.Query
}

// Run claims and executes jobs until ctx is cancelled.
func (w *Worker) Run(ctx context.Context) error {
	if w.Slots < 1 {
		w.Slots = 2
	}
	if w.Lease <= 0 {
		w.Lease = 30 * time.Second
	}
	if w.Poll <= 0 {
		w.Poll = time.Second
	}
	if w.PathQ.MaxHops == 0 {
		w.PathQ = paths.DefaultQuery()
	}
	slots := make(chan struct{}, w.Slots)
	lastPurge := time.Time{}
	for {
		select {
		case <-ctx.Done():
			for i := 0; i < w.Slots; i++ {
				slots <- struct{}{} // wait for running jobs
			}
			return ctx.Err()
		case slots <- struct{}{}:
		}
		if w.Retention > 0 && time.Since(lastPurge) > time.Hour {
			lastPurge = time.Now()
			if n, err := w.Store.PurgeOlderThan(ctx, time.Now().Add(-w.Retention)); err != nil {
				w.Log.Warn("retention purge failed", "error", err)
			} else if n > 0 {
				w.Log.Info("retention purge", "scans_deleted", n)
			}
		}
		if depth, err := w.Store.QueueDepth(ctx); err == nil && w.Metrics != nil {
			for k, v := range depth {
				w.Metrics.QueueDepth.WithLabelValues(k).Set(float64(v))
			}
		}
		job, err := w.Store.ClaimJob(ctx, w.ID, []string{"scan", "graph", "drift", "proposal"}, w.Lease)
		if err != nil || job == nil {
			<-slots
			if err != nil && ctx.Err() == nil {
				w.Log.Warn("claim failed", "error", err)
			}
			select {
			case <-ctx.Done():
			case <-time.After(w.Poll):
			}
			continue
		}
		go func() {
			defer func() { <-slots }()
			w.handle(ctx, job)
		}()
	}
}

func (w *Worker) handle(parent context.Context, j *store.Job) {
	deadline := j.Deadline
	if deadline <= 0 {
		deadline = 10 * time.Minute
	}
	ctx, cancel := context.WithTimeout(parent, deadline)
	defer cancel()
	// Heartbeat: extend the lease; losing it cancels the job context.
	hbDone := make(chan struct{})
	go func() {
		defer close(hbDone)
		t := time.NewTicker(w.Lease / 3)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if err := w.Store.Heartbeat(ctx, j, w.Lease); errors.Is(err, store.ErrLeaseLost) {
					w.Log.Warn("lease lost; stopping job", "job", j.ID, "kind", j.Kind)
					cancel()
					return
				}
			}
		}
	}()
	log := w.Log.With("job", j.ID, "kind", j.Kind, "attempt", j.Attempt)
	start := time.Now()
	var err error
	switch j.Kind {
	case "scan":
		err = w.runScan(ctx, j)
	case "graph":
		err = w.runGraph(ctx, j)
	case "drift":
		err = w.runDrift(ctx, j)
	case "proposal":
		err = w.runProposal(ctx, j)
	default:
		err = fmt.Errorf("unknown job kind %q", j.Kind)
	}
	cancel()
	<-hbDone
	// Use a fresh context for bookkeeping: the job context may be cancelled.
	bctx, bcancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer bcancel()
	switch classify(err, parent.Err() != nil) {
	case outcomeDone:
		log.Info("job done", "duration_ms", time.Since(start).Milliseconds())
	case outcomeLeaseLost:
		log.Warn("job abandoned: lease lost")
	case outcomeShutdown:
		// Worker shutdown: leave the job running; its lease expires and another
		// worker reclaims it with a new attempt and fencing token.
		log.Info("worker stopping; job left for lease expiry")
	case outcomeCancelled:
		if e := w.Store.MarkCancelled(bctx, j); e != nil {
			log.Warn("mark cancelled failed", "error", e)
		}
		log.Info("scan cancelled")
		if w.Metrics != nil {
			w.Metrics.ScansTotal.WithLabelValues("CANCELLED", "").Inc()
		}
	default:
		code := redact.ErrorCode(err)
		transient := retryable(err)
		log.Warn("job failed", "code", code, "transient", transient, "error", err)
		if e := w.Store.RetryOrFail(bctx, j, code, redact.ErrorMessage(err), transient); e != nil {
			log.Warn("record failure failed", "error", e)
		}
		if j.Kind == "scan" && w.Metrics != nil && !transient {
			w.Metrics.ScansTotal.WithLabelValues("FAILED", "").Inc()
		}
	}
}

// outcome says how a finished job attempt is recorded.
type outcome int

const (
	outcomeDone      outcome = iota // the job wrote its own result
	outcomeLeaseLost                // a newer attempt owns the job: write nothing
	outcomeShutdown                 // this worker is stopping: leave the job for lease expiry
	outcomeCancelled                // cancellation was requested: mark the scan CANCELLED
	outcomeFailed                   // record the failure (retried if transient)
)

// classify decides how to record a job attempt that returned err; stopping
// reports whether the worker's own context was cancelled. The order matters:
// after a lost lease nothing may be written, and a stopping worker must not
// record the interruption it caused as a failure. A cancellation requested
// while the worker stops is recorded by the next attempt, which sees it on its
// first fenced phase update.
func classify(err error, stopping bool) outcome {
	switch {
	case err == nil:
		return outcomeDone
	case errors.Is(err, store.ErrLeaseLost):
		return outcomeLeaseLost
	case stopping:
		return outcomeShutdown
	case errors.Is(err, store.ErrCancelled):
		return outcomeCancelled
	default:
		return outcomeFailed
	}
}

func retryable(err error) bool {
	var se *redact.SafeError
	if errors.As(err, &se) {
		return se.Retryable
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "connection refused") || strings.Contains(msg, "connection reset") || strings.Contains(msg, "timeout")
}

// ---- scan ----------------------------------------------------------------------

func (w *Worker) runScan(ctx context.Context, j *store.Job) error {
	sc, src, err := w.Store.ScanForJob(ctx, j)
	if err != nil {
		return err
	}
	if err := w.Store.SetScanPhase(ctx, j, domain.ScanCollecting); err != nil {
		return err
	}
	start := time.Now()
	var recs []domain.RawRecord
	var cov domain.Coverage
	var scope string
	switch {
	case src.Mode == "OFFLINE":
		im, err := w.Store.GetImport(ctx, j.WorkspaceID, sc.ImportID)
		if err != nil {
			return err
		}
		recs, cov, scope = im.Records, im.Coverage, im.Repository+"/"+im.TFWorkspace
	case src.Mode == "DEMO" && src.Provider == "aws":
		var sc2 awscol.Scope
		_ = json.Unmarshal(src.AllowedScope, &sc2)
		loaded, err := fixture.Load(strings.NewReader(string(awsfixtures.Demo)), "", time.Now())
		if err != nil {
			return err
		}
		if loaded.Scope != sc2.AccountID {
			return redact.NewSafe("DEMO_SCOPE_MISMATCH", "DEMO sources must use the fixture account "+loaded.Scope, false, nil)
		}
		recs, cov, scope = loaded.Records, loaded.Coverage, loaded.Scope
	case src.Mode == "DEMO" && src.Provider == "azure":
		var sc2 azcol.Scope
		_ = json.Unmarshal(src.AllowedScope, &sc2)
		loaded, err := fixture.Load(strings.NewReader(string(azurefixtures.Demo)), "", time.Now())
		if err != nil {
			return err
		}
		if len(sc2.Subscriptions) != 1 || !strings.EqualFold(sc2.Subscriptions[0], loaded.Scope) {
			return redact.NewSafe("DEMO_SCOPE_MISMATCH", "Azure DEMO sources must use the fixture subscription "+loaded.Scope, false, nil)
		}
		recs, cov, scope = loaded.Records, loaded.Coverage, loaded.Scope
	case src.Mode == "LIVE" && src.Provider == "aws":
		if w.AWS == nil {
			return redact.NewSafe("LIVE_NOT_CONFIGURED", "LIVE collection is not configured on this worker (LIVE_NOT_VALIDATED)", false, nil)
		}
		var sco awscol.Scope
		if err := json.Unmarshal(sc.Scope, &sco); err != nil {
			return err
		}
		f, err := w.AWS(ctx)
		if err != nil {
			return redact.NewSafe("AWS_CONFIG_FAILED", "could not load AWS SDK configuration", true, err)
		}
		sink := &awscol.SliceSink{}
		cov, err = awscol.New(f).Collect(ctx, sco, sink)
		if err != nil {
			return err
		}
		recs, scope = sink.Records, sco.AccountID
	case src.Mode == "LIVE" && src.Provider == "kubernetes":
		var sco k8scol.Scope
		if err := json.Unmarshal(sc.Scope, &sco); err != nil {
			return err
		}
		if w.Kubernetes == nil {
			return redact.NewSafe("LIVE_NOT_CONFIGURED", "Kubernetes collection is not configured on this worker (CSPM_KUBECONFIG)", false, nil)
		}
		client, err := w.Kubernetes(sco.Context)
		if err != nil {
			return err
		}
		sink := &awscol.SliceSink{}
		cov, err = k8scol.New(client).Collect(ctx, sco, sink)
		if err != nil {
			return err
		}
		recs, scope = sink.Records, sco.Context
	case src.Mode == "LIVE" && src.Provider == "azure":
		var sco azcol.Scope
		if err := json.Unmarshal(sc.Scope, &sco); err != nil {
			return err
		}
		if w.Azure == nil {
			return redact.NewSafe("LIVE_NOT_CONFIGURED", "Azure collection is not configured on this worker (LIVE_NOT_VALIDATED)", false, nil)
		}
		q, err := w.Azure()
		if err != nil {
			return redact.NewSafe("AZURE_CONFIG_FAILED", "could not create the Azure credential", true, err)
		}
		recs, cov, err = azcol.New(q).Collect(ctx, sco)
		if err != nil {
			return err
		}
		scope = strings.ToLower(strings.Join(sco.Subscriptions, ","))
	default:
		return redact.NewSafe("UNSUPPORTED_MODE", "unsupported source mode", false, nil)
	}
	if w.Metrics != nil && src.Mode == "LIVE" {
		for _, e := range cov {
			if e.Status != domain.CoverageComplete {
				w.Metrics.CollectorErrors.WithLabelValues(e.Collector, e.ErrorCode).Inc()
			}
		}
	}
	for i := range cov {
		cov[i].Required = w.Baseline.CollectorRequired(cov[i].Collector)
	}
	prev, err := w.Store.Previous(ctx, j.WorkspaceID, src.ID)
	if err != nil {
		return err
	}
	pctx, pcancel := context.WithCancel(ctx)
	defer pcancel()
	var phaseErr error
	pipe := scan.New(w.Engine)
	evalStart := time.Now()
	pipe.Progress = func(st domain.ScanStatus) {
		if st == domain.ScanPublishing && w.Metrics != nil {
			w.Metrics.PolicyEval.Observe(time.Since(evalStart).Seconds())
		}
		if st == domain.ScanEvaluating {
			evalStart = time.Now()
		}
		if err := w.Store.SetScanPhase(ctx, j, st); err != nil && phaseErr == nil {
			phaseErr = err
			pcancel()
		}
	}
	provider := src.Provider
	res, err := pipe.Run(pctx, scan.Input{Workspace: j.WorkspaceID, SnapshotID: store.NewID(), Provider: provider, Scope: scope,
		Records: recs, Coverage: cov, Baseline: w.Baseline, Previous: prev, Now: time.Now(), PathQuery: &w.PathQ})
	if phaseErr != nil {
		return phaseErr
	}
	if err != nil {
		return err
	}
	snap, err := w.Store.StageSnapshot(ctx, j, sc, res)
	if err != nil {
		return err
	}
	if err := w.Store.PublishSnapshot(ctx, j, sc.ID, snap, res); err != nil {
		return err
	}
	if w.Metrics != nil {
		w.Metrics.ScanDuration.WithLabelValues(src.Provider).Observe(time.Since(start).Seconds())
		w.Metrics.ScansTotal.WithLabelValues(string(res.Status), src.Provider).Inc()
		if res.Status == domain.ScanPartial {
			w.Metrics.PartialScans.Inc()
		}
	}
	return nil
}

// ---- graph ---------------------------------------------------------------------

func (w *Worker) runGraph(ctx context.Context, j *store.Job) error {
	snap := j.RefID
	start := time.Now()
	g, err := w.Store.LoadGraph(ctx, snap)
	if err != nil {
		return err
	}
	findings, err := w.Store.SnapshotFindings(ctx, snap)
	if err != nil {
		return err
	}
	prio := map[string]domain.ScoreRange{}
	for _, f := range findings {
		cur := prio[f.ResourceKey]
		if f.Priority.Max > cur.Max {
			cur.Max = f.Priority.Max
		}
		if f.Priority.Min > cur.Min {
			cur.Min = f.Priority.Min
		}
		prio[f.ResourceKey] = cur
	}
	backend := "memory"
	var out paths.Outcome
	if w.Neo4j != nil {
		backend = "neo4j"
		if err := (&graph.Neo4jProjector{Driver: w.Neo4j, Database: w.Neo4jDB}).Build(ctx, g); err != nil {
			return redact.NewSafe("GRAPH_PROJECTION_FAILED", "Neo4j projection failed; findings remain available (GRAPH_PENDING)", true, err)
		}
		if w.Metrics != nil {
			w.Metrics.GraphProjection.Observe(time.Since(start).Seconds())
		}
		pstart := time.Now()
		out, err = (&paths.Neo4jAnalyzer{Driver: w.Neo4j, Database: w.Neo4jDB}).Find(ctx, snap, w.PathQ, prio)
		if err != nil {
			return redact.NewSafe("PATH_ANALYSIS_FAILED", "path analysis on Neo4j failed", true, err)
		}
		if w.Metrics != nil {
			w.Metrics.PathAnalysis.Observe(time.Since(pstart).Seconds())
		}
	} else {
		if w.Metrics != nil {
			w.Metrics.GraphProjection.Observe(time.Since(start).Seconds())
		}
		pstart := time.Now()
		out, err = paths.Find(ctx, g, w.PathQ, prio)
		if err != nil {
			return err
		}
		if w.Metrics != nil {
			w.Metrics.PathAnalysis.Observe(time.Since(pstart).Seconds())
		}
	}
	if out.Truncated && w.Metrics != nil {
		w.Metrics.PathsTruncated.Inc()
	}
	return w.Store.SaveGraphResult(ctx, j, snap, backend, g, out)
}

// ---- drift ---------------------------------------------------------------------

func (w *Worker) runDrift(ctx context.Context, j *store.Job) error {
	d, err := w.Store.DriftInput(ctx, j)
	if err != nil {
		return err
	}
	base, _, bprov, err := w.Store.SnapshotResources(ctx, j.WorkspaceID, d.BaselineSnapshotID)
	if err != nil {
		return err
	}
	obs, cov, oprov, err := w.Store.SnapshotResources(ctx, j.WorkspaceID, d.ObservedSnapshotID)
	if err != nil {
		return err
	}
	if bprov != "terraform" || oprov != "aws" {
		return redact.NewSafe("DRIFT_INVALID_PAIR", "baseline must be a terraform snapshot and observed an aws snapshot", false, nil)
	}
	account := ""
	if len(obs) > 0 {
		account = strings.Split(obs[0].Key, ":")[1]
	}
	region := ""
	for _, r := range base {
		if r.Region != "" && r.Region != "global" && r.Region != "unknown" {
			region = r.Region
			break
		}
	}
	res, err := drift.Compare(ctx, drift.Baseline{Resources: base, Confirmation: d.Confirmation, Region: region},
		drift.Observed{AccountID: account, Resources: obs, Coverage: cov}, d.Operator)
	if err != nil {
		return err
	}
	status := map[string]domain.Status{}
	if p, ok := w.Engine.Policy("DRIFT-01"); ok {
		for _, r := range drift.FieldResources(res) {
			ev := w.Engine.EvaluatePolicy(ctx, p, r, nil)
			a := r.Attributes
			status[fmt.Sprint(a["tf_address"])+"|"+fmt.Sprint(a["live_key"])+"|"+fmt.Sprint(a["field_path"])] = ev.Status
		}
	}
	return w.Store.SaveDrift(ctx, j, res, status)
}

// ---- remediation proposals ---------------------------------------------------------

func (w *Worker) runProposal(ctx context.Context, j *store.Job) error {
	prop, branch, err := w.Svc.LoadProposal(ctx, j.WorkspaceID, j.RefID)
	if err != nil {
		return err
	}
	rec, err := w.Store.GetProposal(ctx, j.WorkspaceID, j.RefID)
	if err != nil {
		return err
	}
	f, err := w.Store.GetFinding(ctx, j.WorkspaceID, rec.FindingID)
	if err != nil {
		return err
	}
	addr := ""
	if len(f.Terraform) > 0 {
		var tfm domain.TerraformMeta
		_ = json.Unmarshal(f.Terraform, &tfm)
		addr = tfm.Address
	}
	if addr == "" {
		if addr, err = w.Store.MappingFor(ctx, j.WorkspaceID, f.Finding.ResourceKey); err != nil {
			return err
		}
	}
	wt, cleanup, err := w.Svc.Worktree(ctx, prop.Repository, prop.BaseSHA)
	if err != nil {
		return err
	}
	defer cleanup()
	np, err := remediate.Propose(ctx, remediate.Request{Finding: f.Finding, TerraformAddr: addr, DeclaredPublic: strings.EqualFold(f.Tags[domain.TagVisibility], "public"),
		TemplateID: prop.TemplateID, Repository: prop.Repository, BaseSHA: prop.BaseSHA, WorktreeDir: wt, AllowedRepos: w.Svc.Proc.AllowedRepos, Now: time.Now()})
	if err != nil {
		return err
	}
	opts := w.Terraform
	opts.Timeout = 2 * time.Minute
	if opts.ProviderMirror != "" { // fresh plans before and after the patch
		opts.Reevaluate = reeval.Func(opts, w.Engine, w.Baseline, wt, np.Files, addr, f.Finding.PolicyID, time.Now())
	}
	remediate.Validate(ctx, np, wt, opts)
	np.ID = prop.ID
	np.CreatedAt = prop.CreatedAt
	doc, _ := json.Marshal(struct {
		remediate.Proposal
		BaseBranch string `json:"base_branch"`
	}{*np, branch})
	// Result and job completion in one fenced transaction: an attempt interrupted
	// before this point is re-run from DRAFT, never over a later approval.
	return w.Store.FinishProposal(ctx, j, store.ProposalRecord{ID: np.ID, WorkspaceID: j.WorkspaceID, FindingID: rec.FindingID, Document: doc,
		State: string(np.State), PatchHash: np.PatchHash, BaseSHA: np.BaseSHA, Repository: np.Repository})
}
