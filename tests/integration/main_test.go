//go:build integration

// Package integration runs the system against real PostgreSQL and Neo4j
// containers (Testcontainers). Run with: go test -tags integration ./tests/integration/...
// Without a Docker daemon the tests are skipped and reported as not run.
package integration

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"testing"
	"time"

	"github.com/testcontainers/testcontainers-go"
	tcneo4j "github.com/testcontainers/testcontainers-go/modules/neo4j"
	tcpg "github.com/testcontainers/testcontainers-go/modules/postgres"
	"github.com/testcontainers/testcontainers-go/wait"

	"cloud-security-scanner/internal/store"
)

// Pinned images (no "latest", ADR-0006).
const (
	postgresImage = "postgres:17.12-alpine"
	neo4jImage    = "neo4j:5.26.35-community"
	neo4jPassword = "integration-test-only"
)

var (
	dsn      string
	boltURL  string
	dockerOK bool
	quiet    = slog.New(slog.NewTextHandler(io.Discard, nil))
)

func TestMain(m *testing.M) { os.Exit(run(m)) }

// run keeps every container cleanup in a defer that executes before os.Exit.
func run(m *testing.M) int {
	require := os.Getenv("CSPM_REQUIRE_DOCKER") == "true"
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	pg, err := tcpg.Run(ctx, postgresImage, tcpg.WithDatabase("cspm"), tcpg.WithUsername("cspm"), tcpg.WithPassword("cspm"),
		testcontainers.WithWaitStrategy(wait.ForLog("database system is ready to accept connections").WithOccurrence(2).WithStartupTimeout(90*time.Second)))
	if pg != nil {
		defer func() { _ = pg.Terminate(context.Background()) }()
	}
	if err != nil {
		if require {
			fmt.Fprintln(os.Stderr, "integration: Docker required (CSPM_REQUIRE_DOCKER=true) but unavailable:", err)
			return 1
		}
		fmt.Fprintln(os.Stderr, "integration: PostgreSQL container unavailable, tests will be SKIPPED:", err)
		return m.Run()
	}
	dockerOK = true
	if dsn, err = pg.ConnectionString(ctx, "sslmode=disable"); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if err := store.Migrate(ctx, dsn); err != nil {
		fmt.Fprintln(os.Stderr, "migrate:", err)
		return 1
	}
	if os.Getenv("CSPM_SKIP_NEO4J") != "true" {
		n, err := tcneo4j.Run(ctx, neo4jImage, tcneo4j.WithAdminPassword(neo4jPassword))
		if n != nil {
			defer func() { _ = n.Terminate(context.Background()) }()
		}
		switch {
		case err == nil:
			boltURL, _ = n.BoltUrl(ctx)
		case require:
			fmt.Fprintln(os.Stderr, "integration: Neo4j container required but unavailable:", err)
			return 1
		default:
			fmt.Fprintln(os.Stderr, "integration: Neo4j container unavailable, Neo4j tests will be skipped:", err)
		}
	}
	return m.Run()
}

func needDocker(t *testing.T) {
	t.Helper()
	if !dockerOK {
		t.Skip("Docker not available: integration test NOT RUN")
	}
}
