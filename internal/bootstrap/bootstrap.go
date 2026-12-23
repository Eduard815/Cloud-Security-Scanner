// Package bootstrap wires shared dependencies for the api, worker and mcp processes.
package bootstrap

import (
	"context"
	"fmt"
	"log/slog"
	"os"

	"cloud-security-scanner/internal/auth"
	"cloud-security-scanner/internal/config"
	"cloud-security-scanner/internal/github"
	"cloud-security-scanner/internal/policy"
	"cloud-security-scanner/internal/service"
	"cloud-security-scanner/internal/store"
)

// Deps are the shared components.
type Deps struct {
	Proc     *config.Process
	Store    *store.PG
	Engine   *policy.Engine
	Baseline *config.Baseline
	Svc      *service.Service
}

// Open loads configuration, connects to PostgreSQL and compiles the policy bundle.
func Open(ctx context.Context, log *slog.Logger) (*Deps, error) {
	proc, err := config.FromEnv()
	if err != nil {
		return nil, err
	}
	st, err := store.Open(ctx, proc.DatabaseURL)
	if err != nil {
		return nil, err
	}
	eng, err := policy.NewDefault(ctx)
	if err != nil {
		st.Close()
		return nil, err
	}
	base, err := config.LoadBaseline(proc.BaselineFile)
	if err != nil {
		st.Close()
		return nil, err
	}
	svc := &service.Service{Store: st, Engine: eng, Baseline: base, Proc: proc}
	if proc.GitHubAppID != 0 {
		app, err := github.New(github.Config{AppID: proc.GitHubAppID, InstallationID: proc.GitHubInstall, PrivateKeyFile: proc.GitHubKeyFile, AllowedRepos: proc.AllowedRepos})
		if err != nil {
			log.Warn("GitHub App not available; proposals can only be exported", "code", "GITHUB_NOT_CONFIGURED")
		} else {
			svc.GitHub = app
		}
	}
	return &Deps{Proc: proc, Store: st, Engine: eng, Baseline: base, Svc: svc}, nil
}

// SyncCatalog records the bundle in policy_catalog.
func (d *Deps) SyncCatalog(ctx context.Context) error {
	var rows []store.CatalogRow
	for _, p := range d.Engine.Policies() {
		rows = append(rows, store.CatalogRow{PolicyID: p.ID, Version: p.Version, Severity: string(p.Severity), Title: p.Title, Level: p.Level,
			ApplicableTypes: p.ApplicableTypes, Checksum: d.Engine.BundleHash()})
	}
	return d.Store.SyncCatalog(ctx, rows)
}

// BootstrapTokens registers configured tokens; when no operator token is
// configured, one is generated and written to the token file (0600).
func (d *Deps) BootstrapTokens(ctx context.Context, log *slog.Logger) error {
	ws := store.DefaultWorkspace
	op := d.Proc.OperatorToken
	if op == "" {
		if b, err := os.ReadFile(d.Proc.TokenFile); err == nil && len(b) > 10 {
			op = string(trim(b))
		} else {
			op = auth.NewToken("cspm_op")
			if err := auth.WriteTokenFile(d.Proc.TokenFile, op); err != nil {
				return fmt.Errorf("write token file: %w", err)
			}
			log.Info("generated operator token", "token_file", d.Proc.TokenFile)
		}
	}
	if _, err := d.Store.CreateToken(ctx, ws, "local-operator", "operator", auth.Hash(op), nil); err != nil {
		return err
	}
	if d.Proc.ViewerToken != "" {
		if _, err := d.Store.CreateToken(ctx, ws, "viewer", "viewer", auth.Hash(d.Proc.ViewerToken), nil); err != nil {
			return err
		}
	}
	if d.Proc.MCPToken != "" {
		if _, err := d.Store.CreateToken(ctx, ws, "mcp-agents", "mcp", auth.Hash(d.Proc.MCPToken), nil); err != nil {
			return err
		}
	}
	return nil
}

func trim(b []byte) []byte {
	for len(b) > 0 && (b[len(b)-1] == '\n' || b[len(b)-1] == '\r' || b[len(b)-1] == ' ') {
		b = b[:len(b)-1]
	}
	return b
}
