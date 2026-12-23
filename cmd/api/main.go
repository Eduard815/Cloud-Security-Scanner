// Command api serves the REST API on loopback by default. "api migrate" applies
// database migrations and exits (used by the Compose migrator service).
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

	"cloud-security-scanner/internal/api"
	"cloud-security-scanner/internal/auth"
	"cloud-security-scanner/internal/bootstrap"
	"cloud-security-scanner/internal/store"
	"cloud-security-scanner/internal/telemetry"
)

func main() {
	log := telemetry.Logger(os.Stderr, slog.LevelInfo)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		// Used by the container health check (distroless image: no curl).
		c := &http.Client{Timeout: 2 * time.Second}
		addr := os.Getenv("CSPM_LISTEN")
		if addr == "" {
			addr = "127.0.0.1:8080"
		}
		if strings.HasPrefix(addr, "0.0.0.0:") {
			addr = "127.0.0.1:" + strings.TrimPrefix(addr, "0.0.0.0:")
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+addr+"/healthz", nil) //nolint:gosec // loopback health probe of this process
		if err != nil {
			os.Exit(1)
		}
		resp, err := c.Do(req) //nolint:gosec // loopback health probe of this process
		if err != nil {
			os.Exit(1)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			os.Exit(1)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "migrate" {
		dsn := os.Getenv("CSPM_DATABASE_URL")
		if err := store.Migrate(ctx, dsn); err != nil {
			log.Error("migration failed", "error", err)
			os.Exit(1)
		}
		log.Info("migrations applied")
		return
	}
	if err := run(ctx, log); err != nil {
		log.Error("api stopped", "error", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, log *slog.Logger) error {
	d, err := bootstrap.Open(ctx, log)
	if err != nil {
		return err
	}
	defer d.Store.Close()
	if err := d.SyncCatalog(ctx); err != nil {
		return err
	}
	if err := d.BootstrapTokens(ctx, log); err != nil {
		return err
	}
	m := telemetry.NewMetrics()
	srv := &api.Server{Svc: d.Svc, Tokens: d.Store, Sessions: auth.NewSessions(8*time.Hour, d.Proc.SecureCookies), Metrics: m, Log: log,
		UIOrigin: d.Proc.UIOrigin, Ready: d.Store.Ping}
	httpSrv := &http.Server{Addr: d.Proc.Listen, Handler: srv.Routes(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 60 * time.Second,
		WriteTimeout: 90 * time.Second, IdleTimeout: 120 * time.Second, MaxHeaderBytes: 64 << 10}
	if err := d.Proc.CheckListen(d.Proc.MetricsListen); err != nil {
		return err
	}
	metricsSrv := &http.Server{Addr: d.Proc.MetricsListen, Handler: m.Handler(), ReadHeaderTimeout: 5 * time.Second}
	errc := make(chan error, 2)
	go func() { errc <- httpSrv.ListenAndServe() }()
	go func() { errc <- metricsSrv.ListenAndServe() }()
	log.Info("api listening", "addr", d.Proc.Listen, "metrics", d.Proc.MetricsListen)
	select {
	case <-ctx.Done():
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	}
	sctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	_ = metricsSrv.Shutdown(sctx)
	return httpSrv.Shutdown(sctx)
}
