package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"cloud-security-scanner/internal/collect/fixture"
	"cloud-security-scanner/internal/config"
	"cloud-security-scanner/internal/domain"
	"cloud-security-scanner/internal/drift"
	"cloud-security-scanner/internal/evalset"
	"cloud-security-scanner/internal/graph"
	"cloud-security-scanner/internal/labgen"
	"cloud-security-scanner/internal/normalize"
	"cloud-security-scanner/internal/paths"
	"cloud-security-scanner/internal/policy"
	"cloud-security-scanner/internal/reeval"
	"cloud-security-scanner/internal/remediate"
	"cloud-security-scanner/internal/scan"
)

func writeOut(path string, stdout io.Writer, data []byte) error {
	if path == "" {
		_, err := stdout.Write(data)
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}

func pretty(v any) []byte {
	b, _ := json.MarshalIndent(v, "", "  ")
	return append(b, '\n')
}

// ---- eval ----------------------------------------------------------------------

func cmdEval(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("eval", flag.ContinueOnError)
	set := fs.String("set", "lab/expected/eval-set-v1.json", "frozen evaluation set")
	out := fs.String("out", "", "write JSON report here (a .md report is written next to it)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	s, hash, err := evalset.Load(*set)
	if err != nil {
		return err
	}
	eng, err := policy.NewDefault(ctx)
	if err != nil {
		return err
	}
	base, err := config.DefaultBaseline()
	if err != nil {
		return err
	}
	rep, err := evalset.Run(ctx, s, hash, eng, base)
	if err != nil {
		return err
	}
	if *out == "" {
		_, err = fmt.Fprint(stdout, rep.Markdown())
		return err
	}
	if err := writeOut(*out, stdout, pretty(rep)); err != nil {
		return err
	}
	return writeOut(strings.TrimSuffix(*out, ".json")+".md", stdout, []byte(rep.Markdown()))
}

// ---- paths golden ------------------------------------------------------------------

func cmdPaths(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("paths", flag.ContinueOnError)
	exp := fs.String("golden", "lab/expected/paths", "labelled path cases")
	out := fs.String("out", "", "write JSON report")
	if err := fs.Parse(args); err != nil {
		return err
	}
	reps, err := paths.RunGolden(ctx, ".", *exp)
	if err != nil {
		return err
	}
	labelled, found, agree, unlabelled, chokeOK, pass := 0, 0, 0, 0, 0, 0
	for _, r := range reps {
		labelled += r.LabelledPaths
		found += r.FoundLabelled
		agree += r.ConfidenceAgree
		unlabelled += r.UnlabelledReported
		if r.ChokePointsCorrect {
			chokeOK++
		}
		if r.Pass() {
			pass++
		}
	}
	summary := map[string]any{"cases": len(reps), "cases_passing": pass, "labelled_paths": labelled, "labelled_paths_found": found,
		"confidence_agreement": agree, "unlabelled_paths_reported": unlabelled, "choke_points_correct": chokeOK, "reports": reps}
	if *out != "" {
		return writeOut(*out, stdout, pretty(summary))
	}
	fmt.Fprintf(stdout, "path cases: %d (%d passing); labelled paths found %d/%d; confidence agreement %d/%d; unlabelled paths %d; choke points correct %d/%d\n",
		len(reps), pass, found, labelled, agree, found, unlabelled, chokeOK, len(reps))
	for _, r := range reps {
		if !r.Pass() {
			fmt.Fprintf(stdout, "  %s: %v\n", r.CaseID, r.Problems)
		}
	}
	return nil
}

// ---- drift (offline) ----------------------------------------------------------------

func cmdDrift(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("drift", flag.ContinueOnError)
	planPath := fs.String("baseline-plan", "", "terraform plan JSON (baseline)")
	obsPath := fs.String("observed", "", "aws-collection fixture (observed)")
	ws := fs.String("workspace", "lab/drift", "terraform workspace identifier")
	commit := fs.String("confirmed-commit", "", "commit confirmed as applied (omit for INTENT_VS_LIVE)")
	mapping := fs.String("mapping", "", "optional JSON file with operator mappings [{tf_address, live_key}]")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *planPath == "" || *obsPath == "" {
		return errors.New("--baseline-plan and --observed are required")
	}
	now := time.Now().UTC()
	b, err := fixture.LoadFile(*planPath, *ws, now)
	if err != nil {
		return err
	}
	o, err := fixture.LoadFile(*obsPath, "", now)
	if err != nil {
		return err
	}
	n := normalize.New()
	norm := func(recs []domain.RawRecord) []domain.Resource {
		var out []domain.Resource
		for _, r := range recs {
			if res, _, err := n.Normalize(r); err == nil {
				out = append(out, res)
			}
		}
		return out
	}
	var op []drift.Mapping
	if *mapping != "" {
		raw, err := os.ReadFile(*mapping)
		if err != nil {
			return err
		}
		if err := json.Unmarshal(raw, &op); err != nil {
			return err
		}
		for i := range op {
			op[i].VerifiedBy = "operator"
		}
	}
	var conf *drift.Confirmation
	if *commit != "" {
		conf = &drift.Confirmation{Commit: *commit, Workspace: *ws, AppliedAt: now, AccountID: o.Scope}
	}
	region := ""
	if b.Terraform != nil && len(b.Records) > 0 {
		region = b.Records[0].Region
	}
	res, err := drift.Compare(ctx, drift.Baseline{Resources: norm(b.Records), Confirmation: conf, Region: region},
		drift.Observed{AccountID: o.Scope, Resources: norm(o.Records), Coverage: o.Coverage}, op)
	if err != nil {
		return err
	}
	return writeOut("", stdout, pretty(res))
}

// ---- remediate (offline) --------------------------------------------------------------

func cmdRemediate(ctx context.Context, args []string, stdout io.Writer) error {
	if len(args) == 0 || args[0] != "propose" {
		return errors.New("usage: cspm remediate propose --plan PLAN --dir HCL_DIR --finding ADDRESS:POLICY_ID [--template ID] [--replan PLAN | --tf-mirror DIR [--tf-cache DIR]]")
	}
	fs := flag.NewFlagSet("remediate", flag.ContinueOnError)
	planPath := fs.String("plan", "", "plan JSON the finding comes from")
	dir := fs.String("dir", "", "terraform directory (a copy is never modified; the diff is printed)")
	findingFlag := fs.String("finding", "", "terraform address and policy, e.g. aws_s3_bucket.customer_data:S3-01")
	tpl := fs.String("template", "", "template id (default: the policy's template)")
	replan := fs.String("replan", "", "optional plan JSON of the patched code, for re-evaluation")
	tfMirror := fs.String("tf-mirror", os.Getenv("CSPM_TF_PROVIDER_MIRROR"), "Terraform provider mirror: enables validate and fresh plans before/after the patch (never downloads)")
	tfCache := fs.String("tf-cache", os.Getenv("TF_PLUGIN_CACHE_DIR"), "Terraform plugin cache directory")
	ws := fs.String("workspace", "lab/remediation", "workspace identifier")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	addr, pid, ok := strings.Cut(*findingFlag, ":")
	if !ok || *planPath == "" || *dir == "" {
		return errors.New("--plan, --dir and --finding ADDRESS:POLICY_ID are required")
	}
	now := time.Now().UTC()
	res, _, err := offlineScan(ctx, *planPath, "", *ws, now)
	if err != nil {
		return err
	}
	var f *domain.Finding
	for i := range res.Findings {
		if res.Findings[i].ResourceKey == domain.TerraformKey(*ws, addr) && res.Findings[i].PolicyID == pid {
			f = &res.Findings[i]
		}
	}
	if f == nil {
		return fmt.Errorf("no FAIL finding %s on %s in the plan", pid, addr)
	}
	if *tpl == "" {
		*tpl = f.RemediationTemplateID
	}
	const repo = "local/offline"
	sha := strings.Repeat("0", 40)
	p, err := remediate.Propose(ctx, remediate.Request{Finding: *f, TerraformAddr: addr, TemplateID: *tpl, Repository: repo, BaseSHA: sha,
		WorktreeDir: *dir, AllowedRepos: []string{repo}, Now: now})
	if err != nil {
		return err
	}
	opts := remediate.ValidateOptions{ProviderMirror: *tfMirror, PluginCache: *tfCache}
	switch {
	case *replan != "": // a plan of the patched code made elsewhere
		opts.Reevaluate = func(ctx context.Context) (bool, []string, error) {
			after, _, err := offlineScan(ctx, *replan, "", *ws, now)
			if err != nil {
				return false, nil, err
			}
			pass, regressions := scan.Reevaluate(res, after, domain.TerraformKey(*ws, addr), pid)
			return pass, regressions, nil
		}
	case *tfMirror != "": // fresh plans of the code before and after, in the restricted runner
		eng, err := policy.NewDefault(ctx)
		if err != nil {
			return err
		}
		base, err := config.LoadBaseline("")
		if err != nil {
			return err
		}
		opts.Reevaluate = reeval.Func(opts, eng, base, *dir, p.Files, addr, pid, now)
	}
	remediate.Validate(ctx, p, *dir, opts)
	return writeOut("", stdout, pretty(p))
}

// ---- generate / bench -------------------------------------------------------------------

func cmdGenerate(_ context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("generate", flag.ContinueOnError)
	n := fs.Int("resources", 1000, "approximate number of resources")
	seed := fs.Uint64("seed", 42, "seed")
	out := fs.String("out", "", "output file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	return writeOut(*out, stdout, pretty(labgen.Generate(*n, *seed)))
}

type phaseStats struct {
	MedianMS float64   `json:"median_ms"`
	P95MS    float64   `json:"p95_ms"`
	MaxMS    float64   `json:"max_ms"`
	RunsMS   []float64 `json:"runs_ms"`
}

type sizeResult struct {
	Resources      int                   `json:"resources"`
	Evaluations    int                   `json:"evaluations"`
	Relations      int                   `json:"relations"`
	Paths          int                   `json:"paths"`
	PathsTruncated bool                  `json:"paths_truncated"`
	Phases         map[string]phaseStats `json:"phases"`
	PeakHeapMB     float64               `json:"peak_heap_mb"`
	PeakSysMB      float64               `json:"peak_sys_mb"`
}

func cmdBench(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("bench", flag.ContinueOnError)
	sizes := fs.String("sizes", "1000,5000,20000", "comma separated sizes")
	runs := fs.Int("runs", 5, "measured runs per size (after one warm-up)")
	seed := fs.Uint64("seed", 42, "generator seed")
	out := fs.String("out", "", "JSON report path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *runs < 5 {
		return errors.New("at least 5 measured runs are required (SPEC §17)")
	}
	eng, err := policy.NewDefault(ctx)
	if err != nil {
		return err
	}
	base, _ := config.DefaultBaseline()
	report := map[string]any{
		"tool": "cspm bench", "date": time.Now().UTC().Format(time.RFC3339), "seed": *seed, "runs": *runs, "warmup_runs": 1,
		"go": runtime.Version(), "goos": runtime.GOOS, "goarch": runtime.GOARCH, "cpus": runtime.NumCPU(),
		"cpu_model": cpuModel(), "policy_bundle": eng.Version(), "path_limits": paths.DefaultQuery(),
		"note": "In-memory projection and path analysis (Neo4j not used). p95 with 5 runs equals the maximum.",
	}
	var results []sizeResult
	for _, s := range strings.Split(*sizes, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(s))
		if err != nil || n <= 0 {
			return fmt.Errorf("bad size %q", s)
		}
		fx := labgen.Generate(n, *seed)
		sr := sizeResult{Phases: map[string]phaseStats{}}
		samples := map[string][]float64{}
		var peakHeap, peakSys uint64
		for run := 0; run <= *runs; run++ {
			runtime.GC()
			stop := make(chan struct{})
			var wg sync.WaitGroup
			wg.Add(1)
			var heap, sys uint64
			go func() {
				defer wg.Done()
				var m runtime.MemStats
				t := time.NewTicker(5 * time.Millisecond)
				defer t.Stop()
				for {
					runtime.ReadMemStats(&m)
					heap, sys = max(heap, m.HeapAlloc), max(sys, m.Sys)
					select {
					case <-stop:
						return
					case <-t.C:
					}
				}
			}()
			times, counts, err := benchOnce(ctx, eng, base, fx)
			close(stop)
			wg.Wait()
			if err != nil {
				return err
			}
			if run == 0 {
				continue // warm-up
			}
			peakHeap, peakSys = max(peakHeap, heap), max(peakSys, sys)
			for k, v := range times {
				samples[k] = append(samples[k], v)
			}
			sr.Resources, sr.Evaluations, sr.Relations, sr.Paths, sr.PathsTruncated = counts.resources, counts.evaluations, counts.relations, counts.paths, counts.truncated
		}
		for k, v := range samples {
			sort.Float64s(v)
			p95 := v[int(float64(len(v)-1)*0.95+0.5)]
			sr.Phases[k] = phaseStats{MedianMS: median(v), P95MS: p95, MaxMS: v[len(v)-1], RunsMS: v}
		}
		sr.PeakHeapMB = float64(peakHeap) / (1 << 20)
		sr.PeakSysMB = float64(peakSys) / (1 << 20)
		results = append(results, sr)
		fmt.Fprintf(os.Stderr, "size %d: total median %.0f ms, peak heap %.0f MiB\n", sr.Resources, sr.Phases["total_pipeline"].MedianMS, sr.PeakHeapMB)
	}
	report["results"] = results
	return writeOut(*out, stdout, pretty(report))
}

type benchCounts struct {
	resources, evaluations, relations, paths int
	truncated                                bool
}

func benchOnce(ctx context.Context, eng *policy.Engine, base *config.Baseline, fx fixture.AWSFixture) (map[string]float64, benchCounts, error) {
	t := map[string]float64{}
	var c benchCounts
	ms := func(start time.Time) float64 { return float64(time.Since(start).Microseconds()) / 1000 }
	// ingest
	start := time.Now()
	n := normalize.New()
	var res []domain.Resource
	for _, r := range fx.Records {
		if x, _, err := n.Normalize(r); err == nil {
			res = append(res, x)
		}
	}
	t["ingest_normalize"] = ms(start)
	c.resources = len(res)
	// rules (parallel, NumCPU workers)
	start = time.Now()
	in := scan.Input{Provider: "aws", Scope: fx.AccountID, Baseline: base}
	jobs := make(chan domain.Resource)
	var wg sync.WaitGroup
	var mu sync.Mutex
	for w := 0; w < runtime.NumCPU(); w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for r := range jobs {
				evs, _ := eng.Evaluate(ctx, r, scan.Context(in, r, base.Declare(r), nil, true))
				mu.Lock()
				c.evaluations += len(evs)
				mu.Unlock()
			}
		}()
	}
	for _, r := range res {
		jobs <- r
	}
	close(jobs)
	wg.Wait()
	t["rules"] = ms(start)
	// projection
	start = time.Now()
	g := graph.Build("bench", res, func(r domain.Resource) bool { return base.Declare(r).Sensitive }, fx.RecordedAt)
	t["graph_projection"] = ms(start)
	c.relations = len(g.Relations)
	start = time.Now()
	g.Subgraph("", 200)
	t["subgraph_200"] = ms(start)
	start = time.Now()
	out, err := paths.Find(ctx, g, paths.DefaultQuery(), nil)
	if err != nil {
		return nil, c, err
	}
	t["paths"] = ms(start)
	c.paths, c.truncated = len(out.Paths), out.Truncated
	// full pipeline (end to end, includes findings and lifecycle)
	start = time.Now()
	if _, err := scan.New(eng).Run(ctx, scan.Input{Workspace: "bench", SnapshotID: "bench", Provider: "aws", Scope: fx.AccountID,
		Records: fx.Records, Coverage: fx.Coverage, Baseline: base, Now: fx.RecordedAt}); err != nil {
		return nil, c, err
	}
	t["total_pipeline"] = ms(start)
	return t, c, nil
}

func median(v []float64) float64 {
	n := len(v)
	if n%2 == 1 {
		return v[n/2]
	}
	return (v[n/2-1] + v[n/2]) / 2
}

func cpuModel() string {
	if v := os.Getenv("PROCESSOR_IDENTIFIER"); v != "" {
		return v
	}
	if b, err := os.ReadFile("/proc/cpuinfo"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(l, "model name") {
				_, v, _ := strings.Cut(l, ":")
				return strings.TrimSpace(v)
			}
		}
	}
	return "unknown"
}

// ---- remote ----------------------------------------------------------------------

func cmdRemote(ctx context.Context, args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: cspm remote scan --source ID [--import ID] | status SCAN_ID | findings SCAN_ID")
	}
	api := os.Getenv("CSPM_API_URL")
	if api == "" {
		api = "http://127.0.0.1:8080"
	}
	tok := os.Getenv("CSPM_API_TOKEN")
	if tok == "" {
		return errors.New("CSPM_API_TOKEN is required")
	}
	do := func(method, path string, body any, hdr map[string]string) error {
		var rd io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rd = bytes.NewReader(b)
		}
		req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(api, "/")+path, rd) //nolint:gosec // operator-configured local API URL
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err := (&http.Client{Timeout: 60 * time.Second}).Do(req) //nolint:gosec // operator-configured local API URL
		if err != nil {
			return err
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 10<<20))
		_, _ = stdout.Write(b)
		if resp.StatusCode >= 300 {
			return fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		return nil
	}
	switch args[0] {
	case "scan":
		fs := flag.NewFlagSet("remote scan", flag.ContinueOnError)
		src := fs.String("source", "", "source id")
		imp := fs.String("import", "", "import id")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		body := map[string]any{"source_id": *src}
		if *imp != "" {
			body["import_id"] = *imp
		}
		return do("POST", "/api/v1/scans", body, map[string]string{"Idempotency-Key": "cli-" + strconv.FormatInt(time.Now().UnixNano(), 36)})
	case "status":
		if len(args) < 2 {
			return errors.New("scan id required")
		}
		return do("GET", "/api/v1/scans/"+args[1], nil, nil)
	case "findings":
		if len(args) < 2 {
			return errors.New("scan id required")
		}
		return do("GET", "/api/v1/scans/"+args[1]+"/findings?status=active", nil, nil)
	}
	return errors.New("unknown remote command")
}
