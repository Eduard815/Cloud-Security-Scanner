// Command mcp is the read-only MCP server on stdio. stdout carries the protocol;
// logs go to stderr. The token comes from CSPM_MCP_TOKEN and must have role "mcp".
package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"cloud-security-scanner/internal/auth"
	"cloud-security-scanner/internal/bootstrap"
	"cloud-security-scanner/internal/mcpserver"
	"cloud-security-scanner/internal/store"
	"cloud-security-scanner/internal/telemetry"
)

var version = "dev"

func main() {
	log := telemetry.Logger(os.Stderr, slog.LevelInfo)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	d, err := bootstrap.Open(ctx, log)
	if err != nil {
		log.Error("mcp: startup failed", "error", err)
		os.Exit(1)
	}
	defer d.Store.Close()
	var principal *store.Principal
	if tok := os.Getenv("CSPM_MCP_TOKEN"); tok != "" {
		p, err := d.Store.LookupToken(ctx, auth.Hash(tok), time.Now())
		if err == nil && p.Role == "mcp" {
			principal = &p
		}
	}
	if principal == nil {
		log.Warn("mcp: no valid MCP token; every tool call will be rejected")
	}
	srv := (&mcpserver.Server{Reader: d.Svc, Audit: d.Store, Principal: principal, Metrics: telemetry.NewMetrics(), Version: version}).New()
	if err := srv.Run(ctx, &mcp.StdioTransport{}); err != nil && ctx.Err() == nil {
		log.Error("mcp: stopped", "error", err)
		os.Exit(1)
	}
}
