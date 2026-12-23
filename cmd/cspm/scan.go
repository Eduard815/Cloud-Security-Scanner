package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"text/tabwriter"
	"time"

	azcol "cloud-security-scanner/internal/collect/azure"
	"cloud-security-scanner/internal/collect/fixture"
	k8scol "cloud-security-scanner/internal/collect/k8s"
	"cloud-security-scanner/internal/config"
	"cloud-security-scanner/internal/domain"
	"cloud-security-scanner/internal/policy"
	"cloud-security-scanner/internal/scan"
)

// offlineScan loads a fixture and runs the full pipeline in memory.
func offlineScan(ctx context.Context, path, baselinePath, workspace string, at time.Time) (*scan.Result, *fixture.Loaded, error) {
	loaded, err := fixture.LoadFile(path, workspace, at)
	if err != nil {
		return nil, nil, err
	}
	return runLoaded(ctx, loaded, baselinePath, workspace, at)
}

// runLoaded runs the pipeline on any loaded input (fixture, manifests or a live read).
func runLoaded(ctx context.Context, loaded *fixture.Loaded, baselinePath, workspace string, at time.Time) (*scan.Result, *fixture.Loaded, error) {
	base, err := config.LoadBaseline(baselinePath)
	if err != nil {
		return nil, nil, err
	}
	eng, err := policy.NewDefault(ctx)
	if err != nil {
		return nil, nil, err
	}
	if workspace == "" {
		workspace = "offline"
	}
	now := at
	if !loaded.ObservedAt.IsZero() && loaded.Provider != "terraform" {
		now = loaded.ObservedAt
	}
	in := scan.Input{
		Workspace: workspace, SnapshotID: "offline-" + loaded.InputHash[:12], Provider: loaded.Provider,
		Scope: loaded.Scope, Records: loaded.Records, Coverage: loaded.Coverage, Baseline: base, Now: now,
	}
	res, err := scan.New(eng).Run(ctx, in)
	if err != nil {
		return nil, nil, err
	}
	if loaded.Terraform != nil {
		res.Notes = append(res.Notes, loaded.Terraform.Notes...)
	}
	return res, loaded, nil
}

func cmdScan(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fx := fs.String("fixture", "", "terraform plan JSON, aws-collection or azure-resource-graph fixture")
	manifests := fs.String("manifests", "", "directory of Kubernetes YAML manifests (offline, E1)")
	kubeContext := fs.String("kube-context", "", "live Kubernetes scan: kubeconfig context (read-only list/get, E1)")
	kubeconfig := fs.String("kubeconfig", "", "kubeconfig file for --kube-context (default: KUBECONFIG or ~/.kube/config)")
	namespaces := fs.String("namespaces", "", "comma-separated namespace allow list for --kube-context")
	azureSubs := fs.String("azure-subscriptions", "", "live Azure scan through Resource Graph: comma-separated subscription ids (E2, LIVE_NOT_VALIDATED)")
	azureRGs := fs.String("azure-resource-groups", "", "optional comma-separated resource group allow list for --azure-subscriptions")
	baseline := fs.String("baseline", "", "baseline JSON (default: embedded)")
	workspace := fs.String("workspace", "", "workspace / terraform repository identifier")
	atFlag := fs.String("at", "", "observation time RFC3339 (default: now); fixes timestamps for reproducible output")
	format := fs.String("format", "json", "json | summary")
	out := fs.String("out", "", "write output to file instead of stdout")
	timeout := fs.Duration("timeout", 10*time.Minute, "scan deadline")
	if err := fs.Parse(args); err != nil {
		return err
	}
	inputs := 0
	for _, v := range []string{*fx, *manifests, *kubeContext, *azureSubs} {
		if v != "" {
			inputs++
		}
	}
	if inputs != 1 {
		return errors.New("exactly one of --fixture, --manifests, --kube-context or --azure-subscriptions is required (AWS live scans run through the API and worker)")
	}
	at := time.Now().UTC()
	if *atFlag != "" {
		t, err := time.Parse(time.RFC3339, *atFlag)
		if err != nil {
			return fmt.Errorf("--at: %w", err)
		}
		at = t
	}
	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	var res *scan.Result
	var loaded *fixture.Loaded
	var err error
	switch {
	case *fx != "":
		res, loaded, err = offlineScan(ctx, *fx, *baseline, *workspace, at)
	case *manifests != "":
		if loaded, err = loadManifests(*manifests, *workspace, at); err == nil {
			res, loaded, err = runLoaded(ctx, loaded, *baseline, loaded.Scope, at)
		}
	case *kubeContext != "":
		if loaded, err = collectKubernetes(ctx, *kubeconfig, k8scol.Scope{Context: *kubeContext, Namespaces: splitList(*namespaces)}); err == nil {
			res, loaded, err = runLoaded(ctx, loaded, *baseline, *workspace, at)
		}
	default:
		if loaded, err = collectAzure(ctx, azcol.Scope{Subscriptions: splitList(*azureSubs), ResourceGroups: splitList(*azureRGs)}); err == nil {
			res, loaded, err = runLoaded(ctx, loaded, *baseline, *workspace, at)
		}
	}
	if err != nil {
		return err
	}
	w := stdout
	if *out != "" {
		f, err := os.Create(*out)
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }()
		w = f
	}
	if *format == "summary" {
		return summary(w, res, loaded)
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(struct {
		Label string `json:"input_label"`
		*scan.Result
	}{loaded.Label, res})
}

func summary(w io.Writer, res *scan.Result, loaded *fixture.Loaded) error {
	c := res.Counts
	fmt.Fprintf(w, "Input: %s (%s, scope %s)\nStatus: %s   policy %s   snapshot %s\n", loaded.Label, res.Provider, res.Scope, res.Status, res.PolicyVersion, res.SnapshotID)
	comp := "N/A (denominator 0)"
	if c.Compliance != nil {
		comp = fmt.Sprintf("%.1f%% (%d/%d)", *c.Compliance*100, c.Pass, c.Denominator)
	}
	fmt.Fprintf(w, "Resources: %d   PASS %d  FAIL %d  UNKNOWN %d  N/A %d  ERROR %d   compliance %s\n", c.Resources, c.Pass, c.Fail, c.Unknown, c.NotApplicable, c.Error, comp)
	fmt.Fprintf(w, "UNKNOWN is a coverage gap, not a pass. Coverage-rule failures: %d\n\n", c.CoverageFail)
	tw := tabwriter.NewWriter(w, 2, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "PRIORITY\tSEVERITY\tCONF\tPOLICY\tRESOURCE\tLIFECYCLE")
	for _, f := range res.Findings {
		if f.Lifecycle == domain.LifecycleResolved {
			continue
		}
		fmt.Fprintf(tw, "%d-%d\t%s\t%s\t%s\t%s\t%s\n", f.Priority.Min, f.Priority.Max, f.Severity, f.Confidence, f.PolicyID, f.ResourceName, f.Lifecycle)
	}
	_ = tw.Flush()
	fmt.Fprintf(w, "\nPotential paths: %d (truncated: %v). %s\n", len(res.Paths.Paths), res.Paths.Truncated, "Potential path ≠ demonstrated access.")
	for i, p := range res.Paths.Paths {
		if i == 5 {
			break
		}
		fmt.Fprintf(w, "  [%s, priority %d-%d] ", p.Confidence, p.Priority.Min, p.Priority.Max)
		for j, n := range p.NodeKeys {
			if j > 0 {
				fmt.Fprintf(w, " -%s(%s)-> ", p.RelationKinds[j-1], p.States[j-1])
			}
			fmt.Fprint(w, n)
		}
		fmt.Fprintln(w)
	}
	if len(res.Paths.ChokePoints) > 0 {
		fmt.Fprintf(w, "Top choke point: %s (cuts %d paths)\n", res.Paths.ChokePoints[0].NodeKey, res.Paths.ChokePoints[0].PathsCut)
	}
	gaps := map[string]int{}
	for _, g := range res.Gaps {
		gaps[g.PolicyID+" "+g.ReasonCode]++
	}
	if len(gaps) > 0 {
		keys := make([]string, 0, len(gaps))
		for k := range gaps {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		fmt.Fprintln(w, "\nCoverage gaps (UNKNOWN/ERROR):")
		for _, k := range keys {
			fmt.Fprintf(w, "  %-50s %d\n", k, gaps[k])
		}
	}
	return nil
}

func cmdCatalog(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("catalog", flag.ContinueOnError)
	format := fs.String("format", "table", "table | json")
	if err := fs.Parse(args); err != nil {
		return err
	}
	eng, err := policy.NewDefault(ctx)
	if err != nil {
		return err
	}
	if *format == "json" {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(CatalogDoc(eng))
	}
	tw := tabwriter.NewWriter(stdout, 2, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tLEVEL\tSEVERITY\tTYPES\tTITLE")
	for _, p := range eng.Policies() {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%v\t%s\n", p.ID, p.Level, p.Severity, p.ApplicableTypes, p.Title)
	}
	return tw.Flush()
}

// CatalogDoc is the published catalog (policies/catalog/catalog.json).
func CatalogDoc(eng *policy.Engine) any {
	return struct {
		Bundle   string           `json:"bundle_version"`
		Note     string           `json:"note"`
		Policies []*policy.Policy `json:"policies"`
	}{eng.Version(), "Proposed baseline, not a CIS certification. IAM-06 and COVER-01 are coverage evaluations excluded from precision/recall. Levels: M and V (AWS/Terraform), E1 (Kubernetes), E2 (Azure).", eng.Policies()}
}
