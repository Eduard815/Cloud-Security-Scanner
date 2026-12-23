// Command worker claims jobs from PostgreSQL and runs scans, graph projections,
// drift comparisons and remediation proposals.
package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/neo4j/neo4j-go-driver/v5/neo4j"
	"k8s.io/client-go/kubernetes"

	"cloud-security-scanner/internal/bootstrap"
	awscol "cloud-security-scanner/internal/collect/aws"
	azcol "cloud-security-scanner/internal/collect/azure"
	k8scol "cloud-security-scanner/internal/collect/k8s"
	"cloud-security-scanner/internal/redact"
	"cloud-security-scanner/internal/remediate"
	"cloud-security-scanner/internal/telemetry"
	"cloud-security-scanner/internal/worker"
)

func main() {
	log := telemetry.Logger(os.Stderr, slog.LevelInfo)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, log); err != nil && !errors.Is(err, context.Canceled) {
		log.Error("worker stopped", "error", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, log *slog.Logger) error {
	d, err := bootstrap.Open(ctx, log)
	if err != nil {
		return err
	}
	defer d.Store.Close()
	m := telemetry.NewMetrics()
	w := &worker.Worker{Store: d.Store, Svc: d.Svc, Engine: d.Engine, Baseline: d.Baseline, Metrics: m, Log: log,
		ID: d.Proc.WorkerID, Slots: d.Proc.WorkerSlots, Lease: 30 * time.Second, Poll: time.Second,
		Retention: time.Duration(d.Proc.RetentionDays) * 24 * time.Hour}
	// Remediation runner: providers only from a local mirror (never downloaded).
	w.Terraform = remediate.ValidateOptions{TerraformBin: os.Getenv("CSPM_TERRAFORM_BIN"),
		ProviderMirror: os.Getenv("CSPM_TF_PROVIDER_MIRROR"), PluginCache: os.Getenv("TF_PLUGIN_CACHE_DIR")}
	if os.Getenv("CSPM_AWS_LIVE") == "true" {
		profile, region := d.Proc.AWSProfile, d.Proc.AWSHomeRegion
		w.AWS = func(ctx context.Context) (awscol.Factory, error) { return awscol.LoadSDK(ctx, profile, region) }
		log.Info("LIVE collection enabled (read-only, credentials from the default chain)")
	}
	if kc := os.Getenv("CSPM_KUBECONFIG"); kc != "" {
		allowed := map[string]bool{}
		for _, c := range strings.Split(os.Getenv("CSPM_KUBE_CONTEXTS"), ",") {
			if c = strings.TrimSpace(c); c != "" {
				allowed[c] = true
			}
		}
		w.Kubernetes = func(kctx string) (kubernetes.Interface, error) {
			if !allowed[kctx] {
				return nil, redact.NewSafe("KUBE_CONTEXT_NOT_ALLOWED", "context not in CSPM_KUBE_CONTEXTS on this worker", false, nil)
			}
			return k8scol.NewClient(kc, kctx, "cspm-worker-readonly")
		}
		log.Info("Kubernetes LIVE collection enabled (list/get only)", "contexts", len(allowed))
	}
	if os.Getenv("CSPM_AZURE_LIVE") == "true" {
		w.Azure = func() (azcol.Querier, error) { return azcol.NewDefaultQuerier() }
		log.Info("Azure LIVE collection enabled (Resource Graph, read-only)")
	}
	if d.Proc.Neo4jURL != "" {
		pw, err := d.Proc.Neo4jPassword()
		if err != nil {
			return err
		}
		drv, err := neo4j.NewDriverWithContext(d.Proc.Neo4jURL, neo4j.BasicAuth(d.Proc.Neo4jUser, pw, ""))
		if err != nil {
			return err
		}
		defer func() { _ = drv.Close(context.Background()) }()
		w.Neo4j, w.Neo4jDB = drv, "neo4j"
		log.Info("graph backend: neo4j")
	} else {
		log.Info("graph backend: in-memory projection (Neo4j not configured)")
	}
	if err := d.Proc.CheckListen(d.Proc.MetricsListen); err != nil {
		return err
	}
	ms := &http.Server{Addr: d.Proc.MetricsListen, Handler: m.Handler(), ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = ms.ListenAndServe() }()
	defer func() { _ = ms.Close() }()
	log.Info("worker started", "id", d.Proc.WorkerID, "slots", d.Proc.WorkerSlots)
	return w.Run(ctx)
}
